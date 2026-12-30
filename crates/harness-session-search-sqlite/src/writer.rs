//! Corpus snapshot types, Bar v2 validation, SQLite trigram/CJK `IndexWriter`,
//! derived `titles` maintenance, fork path sharing, and `stored_sessions`
//! progress tracking (`revision`, `stored_count`, `prefix_hash`, `header_hash`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/writer.ts:21-203`
//!     (`fieldCode`, `fieldOfCode`, `IndexedSessionHeader`, `IndexPath`,
//!     `IndexWriter`: `addSession`, `setPaths`, `paths`, `addEvent`,
//!     `removeDocs`, `removeSession`, `refreshTitle`, `copyDocs`, `insertDoc`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/extract.ts:11-117`
//!     (`ExtractionConfig`, per-field UTF-8 byte truncation via `truncateUtf8`,
//!     `cleanText` storage normalization)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/source-persistence.ts:25-31,520-528,588-595,622-719`
//!     (`OPEN_END`, `STATE_ROW`, `storedChanged`, `forgetAbsent`, incremental
//!     `prefix_hash` + `header_hash` verification, `registerPaths` fork prefix
//!     sharing, `stored_sessions` progress writes)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/resources/sql/index/*.sql`
//!     and `resources/sql/persistence/*.sql`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (caller-injected corpus snapshots replace ambient persistence discovery
//!     and live event observation; text cleaning, truncation, folding, and CJK
//!     bigrams are reused directly from `harness-session-search`)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 session/doc/byte bounds,
//!     checked integer conversions, zero panics, redacted `Debug` never leaking
//!     document text, titles, revisions, or filesystem paths)

use std::collections::HashSet;
use std::fmt;

use harness_session_search::{
    cjk_grams, clean_text, truncate_utf8, IndexedDocumentInput, SessionMetadata,
    SessionSearchError, SessionSearchField, TextFolder,
};
use harness_types::SessionId;
use rusqlite::{params, Connection, OptionalExtension};

use crate::database::{ExtractionConfig, MAX_PATH_BYTES};
use crate::error::{index_failed, sqlite_index_error};
use crate::hash::Sha256;

/// Exclusive end of a session's own history in `paths.end_seq` (`source-persistence.ts:25`).
pub(crate) const OPEN_END: i64 = i64::MAX;

/// Bar v2 cap on sessions in a single [`SessionSearchCorpusSnapshot`].
pub const MAX_SESSIONS_PER_SNAPSHOT: usize = 4_096;

/// Bar v2 cap on documents in a single [`SessionSnapshot`].
pub const MAX_DOCS_PER_SESSION: usize = 50_000;

/// Bar v2 cap on total documents across one [`SessionSearchCorpusSnapshot`].
pub const MAX_TOTAL_DOCS_PER_SNAPSHOT: usize = 200_000;

/// Bar v2 cap on raw input bytes per document before field-level `truncate_utf8`.
pub const MAX_DOC_INPUT_BYTES: usize = 4 * 1_048_576;

/// Bar v2 cap on UTF-8 bytes in `stored_sessions.revision`.
pub const MAX_REVISION_BYTES: usize = 512;

/// Bar v2 cap on UTF-8 bytes in `sessions.origin`.
pub const MAX_ORIGIN_BYTES: usize = 256;

/// One caller-injected session snapshot for SQLite trigram/CJK indexing
/// (`writer.ts:50-56`, `source-persistence.ts:622-691`).
///
/// Reuses [`SessionMetadata`] and [`IndexedDocumentInput`] from
/// `harness-session-search`. `Debug` redacts `cwd`, `title`, `revision`, and
/// all document text.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSnapshot {
    /// Immutable session header metadata (reused from `harness-session-search`).
    pub header: SessionMetadata,
    /// Persistence revision token: `Some(rev)` marks the whole log indexed;
    /// `None` marks a partial/in-progress prefix (`schema.sql:70-71`).
    pub revision: Option<String>,
    /// Optional explicit stored event count (`stored_sessions.stored_count`).
    /// When `None`, derived from the highest document sequence (`max_seq + 1`,
    /// or `0` when empty).
    pub stored_count: Option<u64>,
    /// Fork-inherited prefix event count (`stored_sessions.inherited`, default `0`).
    pub inherited: u64,
    /// Searchable documents extracted from the session's events (reused from
    /// `harness-session-search`).
    pub documents: Vec<IndexedDocumentInput>,
}

impl SessionSnapshot {
    /// Construct a complete session snapshot with a persistence revision token.
    pub fn new(
        header: SessionMetadata,
        revision: impl Into<String>,
        documents: Vec<IndexedDocumentInput>,
    ) -> Self {
        Self {
            header,
            revision: Some(revision.into()),
            stored_count: None,
            inherited: 0,
            documents,
        }
    }

    /// Construct a partial (in-progress) session snapshot (`revision = None`,
    /// `schema.sql:70-71`).
    pub fn partial(
        header: SessionMetadata,
        stored_count: u64,
        documents: Vec<IndexedDocumentInput>,
    ) -> Self {
        Self {
            header,
            revision: None,
            stored_count: Some(stored_count),
            inherited: 0,
            documents,
        }
    }

    /// Override explicit `stored_count`.
    pub fn with_stored_count(mut self, stored_count: u64) -> Self {
        self.stored_count = Some(stored_count);
        self
    }

    /// Set the fork-inherited prefix event count (`stored_sessions.inherited`).
    pub fn with_inherited(mut self, inherited: u64) -> Self {
        self.inherited = inherited;
        self
    }
}

impl fmt::Debug for SessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSnapshot")
            .field("session_id", &self.header.session_id)
            .field("has_title", &self.header.title.is_some())
            .field("has_cwd", &self.header.cwd.is_some())
            .field("created_at", &self.header.created_at)
            .field("has_origin", &self.header.origin.is_some())
            .field("parent_session", &self.header.parent_session)
            .field("revision_len", &self.revision.as_ref().map(String::len))
            .field("stored_count", &self.stored_count)
            .field("inherited", &self.inherited)
            .field("documents_len", &self.documents.len())
            .finish()
    }
}

/// Complete or partial corpus snapshot injected into
/// [`crate::SqliteSessionSearch::reconcile_corpus`].
///
/// When `complete_listing` is `true` (default), sessions present in the SQLite
/// index but absent from `sessions` are evicted via `remove_session`
/// (`source-persistence.ts:588-595`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSearchCorpusSnapshot {
    /// Sessions to index or reconcile.
    pub sessions: Vec<SessionSnapshot>,
    /// Whether `sessions` represents the full store listing (evicts absent sessions).
    pub complete_listing: bool,
}

impl Default for SessionSearchCorpusSnapshot {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            complete_listing: true,
        }
    }
}

impl SessionSearchCorpusSnapshot {
    /// Construct a full-store corpus snapshot (`complete_listing = true`).
    pub fn complete(sessions: Vec<SessionSnapshot>) -> Self {
        Self {
            sessions,
            complete_listing: true,
        }
    }

    /// Construct a partial corpus snapshot (`complete_listing = false`, does not
    /// evict unlisted sessions).
    pub fn partial(sessions: Vec<SessionSnapshot>) -> Self {
        Self {
            sessions,
            complete_listing: false,
        }
    }
}

impl fmt::Debug for SessionSearchCorpusSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSearchCorpusSnapshot")
            .field("sessions_len", &self.sessions.len())
            .field("complete_listing", &self.complete_listing)
            .finish()
    }
}

/// Read-back view of one `stored_sessions` progress row (`schema.sql:72-81`).
#[derive(Clone, PartialEq, Eq)]
pub struct StoredSessionState {
    /// Local SQLite `sessions.session_key`.
    pub session_key: i64,
    /// Persistence revision token when whole log is indexed, else `None`.
    pub revision: Option<String>,
    /// Number of stored events verified and hashed into `prefix_hash`.
    pub stored_count: u64,
    /// SHA-256 hex digest of indexed searchable documents in `[0, stored_count)`.
    pub prefix_hash: String,
    /// SHA-256 hex digest of canonical session header and `inherited` count.
    pub header_hash: String,
    /// Number of events indexed (may exceed `stored_count` with live tails).
    pub indexed_count: u64,
    /// Exclusive end of the fork-inherited prefix shared via `paths`.
    pub inherited: u64,
    /// Instance ID owning any live suffix beyond `stored_count`.
    pub live_writer: Option<String>,
}

impl fmt::Debug for StoredSessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSessionState")
            .field("session_key", &self.session_key)
            .field("has_revision", &self.revision.is_some())
            .field("stored_count", &self.stored_count)
            .field("prefix_hash_len", &self.prefix_hash.len())
            .field("header_hash_len", &self.header_hash.len())
            .field("indexed_count", &self.indexed_count)
            .field("inherited", &self.inherited)
            .field("has_live_writer", &self.live_writer.is_some())
            .finish()
    }
}

/// Summary returned by [`crate::SqliteSessionSearch::upsert_session_snapshot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpsertSessionReport {
    /// SQLite `sessions.session_key`.
    pub session_key: i64,
    /// `true` when the session was unchanged at the same revision and skipped.
    pub skipped: bool,
    /// `true` when header or prefix diverged and the session was replaced.
    pub replaced: bool,
    /// Number of searchable documents inserted in this call.
    pub docs_written: usize,
    /// Resulting `stored_sessions.stored_count`.
    pub stored_count: u64,
}

/// Summary returned by [`crate::SqliteSessionSearch::reconcile_corpus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Sessions newly indexed or incrementally appended.
    pub sessions_indexed: usize,
    /// Sessions skipped because their revision matched unchanged state.
    pub sessions_skipped: usize,
    /// Sessions replaced because header or prefix hash diverged.
    pub sessions_replaced: usize,
    /// Sessions evicted because they were absent from a complete listing.
    pub sessions_removed: usize,
    /// Total searchable documents inserted in this reconciliation.
    pub docs_written: usize,
}

/// Validated, normalized document ready for SQLite insertion and prefix hashing.
pub(crate) struct PreparedDoc {
    pub(crate) seq: i64,
    pub(crate) time: i64,
    pub(crate) field: SessionSearchField,
    pub(crate) text: String,
}

/// Validated session snapshot prepared before opening a SQLite transaction.
pub(crate) struct ValidatedSessionSnapshot<'a> {
    pub(crate) header: &'a SessionMetadata,
    pub(crate) created_at_i64: i64,
    pub(crate) revision: Option<&'a str>,
    pub(crate) stored_count_i64: i64,
    pub(crate) inherited_i64: i64,
    pub(crate) header_hash: String,
    pub(crate) docs: Vec<PreparedDoc>,
}

/// Validate a single [`SessionSnapshot`] against Bar v2 bounds and normalize
/// its documents using `harness-session-search` pure logic (`truncate_utf8` +
/// `clean_text`).
pub(crate) fn validate_session_snapshot<'a>(
    snapshot: &'a SessionSnapshot,
    extraction: ExtractionConfig,
    total_docs_acc: &mut usize,
) -> Result<ValidatedSessionSnapshot<'a>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::validate_session_snapshot (extract.ts:68-117)";

    if let Some(ref rev) = snapshot.revision {
        if rev.is_empty() || rev.len() > MAX_REVISION_BYTES || rev.contains('\0') {
            return Err(index_failed(
                format!("session revision must be 1..={MAX_REVISION_BYTES} non-NUL UTF-8 bytes"),
                format!("1..={MAX_REVISION_BYTES} bytes without NUL"),
                format!("revision_len={}", rev.len()),
                LOC,
                "supply a bounded non-empty revision string or None for partial snapshots",
            ));
        }
    }
    if let Some(ref cwd) = snapshot.header.cwd {
        if cwd.len() > MAX_PATH_BYTES || cwd.contains('\0') {
            return Err(index_failed(
                format!("session header cwd exceeds {MAX_PATH_BYTES}-byte limit or contains NUL"),
                format!("<= {MAX_PATH_BYTES} bytes without NUL"),
                format!("cwd_len={}", cwd.len()),
                LOC,
                "bound session header cwd within MAX_PATH_BYTES",
            ));
        }
    }
    if let Some(ref origin) = snapshot.header.origin {
        if origin.len() > MAX_ORIGIN_BYTES || origin.contains('\0') {
            return Err(index_failed(
                format!("session header origin exceeds {MAX_ORIGIN_BYTES}-byte limit or contains NUL"),
                format!("<= {MAX_ORIGIN_BYTES} bytes without NUL"),
                format!("origin_len={}", origin.len()),
                LOC,
                "bound session header origin within MAX_ORIGIN_BYTES",
            ));
        }
    }
    if let Some(ref title) = snapshot.header.title {
        if title.len() > MAX_DOC_INPUT_BYTES {
            return Err(index_failed(
                format!("session header title exceeds {MAX_DOC_INPUT_BYTES}-byte limit"),
                format!("<= {MAX_DOC_INPUT_BYTES} bytes"),
                format!("title_len={}", title.len()),
                LOC,
                "bound session header title within MAX_DOC_INPUT_BYTES",
            ));
        }
    }

    let created_at_i64 = i64::try_from(snapshot.header.created_at).map_err(|_| {
        index_failed(
            "session header created_at exceeds SQLite i64 range",
            "created_at <= i64::MAX",
            format!("created_at={}", snapshot.header.created_at),
            LOC,
            "supply Unix epoch milliseconds within i64 range",
        )
    })?;
    let inherited_i64 = i64::try_from(snapshot.inherited)
        .ok()
        .filter(|&v| v < OPEN_END)
        .ok_or_else(|| {
            index_failed(
                "session inherited count exceeds SQLite range",
                "inherited < i64::MAX",
                format!("inherited={}", snapshot.inherited),
                LOC,
                "supply an inherited event count strictly below i64::MAX",
            )
        })?;

    if snapshot.documents.len() > MAX_DOCS_PER_SESSION {
        return Err(index_failed(
            format!("session document count exceeds {MAX_DOCS_PER_SESSION} limit"),
            format!("<= {MAX_DOCS_PER_SESSION} documents"),
            format!("documents_len={}", snapshot.documents.len()),
            LOC,
            "bound documents per session within MAX_DOCS_PER_SESSION",
        ));
    }
    let next_total = total_docs_acc
        .checked_add(snapshot.documents.len())
        .ok_or_else(|| {
            index_failed(
                "snapshot document count overflow",
                format!("<= {MAX_TOTAL_DOCS_PER_SNAPSHOT} total documents"),
                "usize overflow",
                LOC,
                "reduce total documents in the corpus snapshot",
            )
        })?;
    if next_total > MAX_TOTAL_DOCS_PER_SNAPSHOT {
        return Err(index_failed(
            format!("total snapshot documents exceed {MAX_TOTAL_DOCS_PER_SNAPSHOT} limit"),
            format!("<= {MAX_TOTAL_DOCS_PER_SNAPSHOT} total documents"),
            format!("total_docs={next_total}"),
            LOC,
            "bound total documents across one corpus snapshot within MAX_TOTAL_DOCS_PER_SNAPSHOT",
        ));
    }
    *total_docs_acc = next_total;

    let mut max_seq_plus_one: i64 = 0;
    let mut has_explicit_title = false;
    let mut docs: Vec<PreparedDoc> = Vec::with_capacity(snapshot.documents.len());

    for doc in &snapshot.documents {
        if doc.session_id != snapshot.header.session_id {
            return Err(index_failed(
                "document session_id does not match owning session header session_id",
                "matching session_id",
                "mismatched session_id",
                LOC,
                "ensure every IndexedDocumentInput belongs to its SessionSnapshot header",
            ));
        }
        if doc.text.len() > MAX_DOC_INPUT_BYTES {
            return Err(index_failed(
                format!("document text exceeds {MAX_DOC_INPUT_BYTES}-byte Bar v2 input cap"),
                format!("<= {MAX_DOC_INPUT_BYTES} UTF-8 bytes"),
                format!("text_bytes={}", doc.text.len()),
                LOC,
                "truncate oversized document text before passing it to the SQLite indexer",
            ));
        }
        let seq_u64 = doc.seq.unwrap_or(0);
        let seq_i64 = i64::try_from(seq_u64)
            .ok()
            .filter(|&v| v < OPEN_END)
            .ok_or_else(|| {
                index_failed(
                    "document seq exceeds SQLite exclusive history bound",
                    "seq < i64::MAX",
                    format!("seq={seq_u64}"),
                    LOC,
                    "supply event sequence numbers strictly below i64::MAX",
                )
            })?;
        let time_i64 = i64::try_from(doc.time).map_err(|_| {
            index_failed(
                "document time exceeds SQLite i64 range",
                "time <= i64::MAX",
                format!("time={}", doc.time),
                LOC,
                "supply Unix epoch milliseconds within i64 range",
            )
        })?;
        if let Some(next_seq) = seq_i64.checked_add(1) {
            if next_seq > max_seq_plus_one {
                max_seq_plus_one = next_seq;
            }
        }

        if doc.field == SessionSearchField::Thinking && !extraction.index_thinking {
            continue;
        }
        if doc.field == SessionSearchField::ToolResult && !extraction.index_tool_results {
            continue;
        }

        // Reuse harness-session-search pure logic: truncate_utf8 + clean_text.
        let truncated = truncate_utf8(&doc.text, extraction.max_bytes_for(doc.field));
        let cleaned = clean_text(truncated);
        if cleaned.is_empty() {
            continue;
        }
        if doc.field == SessionSearchField::Title {
            has_explicit_title = true;
        }
        docs.push(PreparedDoc {
            seq: seq_i64,
            time: time_i64,
            field: doc.field,
            text: cleaned,
        });
    }

    // If header carries a title and no explicit Title event doc was supplied,
    // index header.title as a seq=0 title doc so title search and derived titles work.
    if !has_explicit_title {
        if let Some(ref raw_title) = snapshot.header.title {
            let cleaned = clean_text(raw_title);
            if !cleaned.is_empty() {
                docs.push(PreparedDoc {
                    seq: 0,
                    time: created_at_i64,
                    field: SessionSearchField::Title,
                    text: cleaned,
                });
                if max_seq_plus_one == 0 {
                    max_seq_plus_one = 1;
                }
            }
        }
    }

    docs.sort_by(|a, b| a.seq.cmp(&b.seq).then_with(|| a.field.code().cmp(&b.field.code())));

    let stored_count_i64 = match snapshot.stored_count {
        Some(explicit) => {
            let val = i64::try_from(explicit)
                .ok()
                .filter(|&v| v < OPEN_END)
                .ok_or_else(|| {
                    index_failed(
                        "session stored_count exceeds SQLite range",
                        "stored_count < i64::MAX",
                        format!("stored_count={explicit}"),
                        LOC,
                        "supply stored_count strictly below i64::MAX",
                    )
                })?;
            if val < max_seq_plus_one {
                return Err(index_failed(
                    "session stored_count is smaller than its highest document sequence + 1",
                    format!("stored_count >= {max_seq_plus_one}"),
                    format!("stored_count={val}"),
                    LOC,
                    "set stored_count >= max_doc_seq + 1 or omit stored_count to infer it",
                ));
            }
            val
        }
        None => max_seq_plus_one,
    };

    if inherited_i64 > stored_count_i64 {
        return Err(index_failed(
            "session inherited count exceeds stored_count",
            format!("inherited <= {stored_count_i64}"),
            format!("inherited={inherited_i64}"),
            LOC,
            "ensure inherited <= stored_count",
        ));
    }

    let header_hash = hash_header(&snapshot.header, inherited_i64);

    Ok(ValidatedSessionSnapshot {
        header: &snapshot.header,
        created_at_i64,
        revision: snapshot.revision.as_deref(),
        stored_count_i64,
        inherited_i64,
        header_hash,
        docs,
    })
}

/// Validate all sessions in a [`SessionSearchCorpusSnapshot`] and reject
/// duplicate session IDs before touching SQLite.
pub(crate) fn validate_corpus_snapshot<'a>(
    corpus: &'a SessionSearchCorpusSnapshot,
    extraction: ExtractionConfig,
) -> Result<Vec<ValidatedSessionSnapshot<'a>>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::validate_corpus_snapshot (source-persistence.ts:479-515)";
    if corpus.sessions.len() > MAX_SESSIONS_PER_SNAPSHOT {
        return Err(index_failed(
            format!("corpus snapshot exceeds {MAX_SESSIONS_PER_SNAPSHOT}-session limit"),
            format!("<= {MAX_SESSIONS_PER_SNAPSHOT} sessions"),
            format!("sessions_len={}", corpus.sessions.len()),
            LOC,
            "bound sessions per corpus snapshot within MAX_SESSIONS_PER_SNAPSHOT",
        ));
    }
    let mut seen: HashSet<&str> = HashSet::with_capacity(corpus.sessions.len());
    let mut total_docs: usize = 0;
    let mut validated = Vec::with_capacity(corpus.sessions.len());
    for session in &corpus.sessions {
        if !seen.insert(session.header.session_id.as_str()) {
            return Err(index_failed(
                "corpus snapshot contains duplicate session_id",
                "unique session_id per snapshot",
                "duplicate session_id",
                LOC,
                "deduplicate SessionSnapshot entries by session_id before reconciling",
            ));
        }
        validated.push(validate_session_snapshot(session, extraction, &mut total_docs)?);
    }
    Ok(validated)
}

/// Deterministic SHA-256 hex digest of immutable header facts + `inherited`
/// (`source-persistence.ts:631`).
pub(crate) fn hash_header(header: &SessionMetadata, inherited: i64) -> String {
    let mut h = Sha256::new();
    h.update_len_prefixed(header.session_id.as_str().as_bytes());
    match &header.cwd {
        Some(cwd) => {
            h.update(&[1]);
            h.update_len_prefixed(cwd.as_bytes());
        }
        None => h.update(&[0]),
    }
    h.update(&header.created_at.to_be_bytes());
    match &header.origin {
        Some(origin) => {
            h.update(&[1]);
            h.update_len_prefixed(origin.as_bytes());
        }
        None => h.update(&[0]),
    }
    match &header.parent_session {
        Some(parent) => {
            h.update(&[1]);
            h.update_len_prefixed(parent.as_str().as_bytes());
        }
        None => h.update(&[0]),
    }
    h.update(&inherited.to_be_bytes());
    h.finalize_hex()
}

/// Deterministic SHA-256 hex digest of prepared searchable documents whose
/// `seq` falls in `[from_seq, end_seq)` (`source-persistence.ts:711-718`).
pub(crate) fn hash_docs_range(docs: &[PreparedDoc], from_seq: i64, end_seq: i64) -> String {
    let mut h = Sha256::new();
    for doc in docs {
        if doc.seq >= from_seq && doc.seq < end_seq {
            h.update(&doc.seq.to_be_bytes());
            h.update(&doc.time.to_be_bytes());
            h.update(&[doc.field.code()]);
            h.update_len_prefixed(doc.text.as_bytes());
        }
    }
    h.finalize_hex()
}

/// Read one `stored_sessions` progress row by `session_id`
/// (`resources/sql/persistence/session-state.sql`).
pub(crate) fn read_stored_session_state(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<StoredSessionState>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::read_stored_session_state (source-persistence.ts:348-350)";
    let row = conn
        .query_row(
            "SELECT st.session_key, st.revision, st.stored_count, st.prefix_hash,
                    st.header_hash, st.indexed_count, st.inherited, st.live_writer
             FROM sessions AS s
             JOIN stored_sessions AS st ON st.session_key = s.session_key
             WHERE s.session_id = ?1",
            [session_id],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(|err| {
            sqlite_index_error(
                "query stored_sessions progress state",
                &err,
                LOC,
                "verify sessions and stored_sessions tables exist",
            )
        })?;
    let Some((
        session_key,
        revision,
        stored_count_i64,
        prefix_hash,
        header_hash,
        indexed_count_i64,
        inherited_i64,
        live_writer,
    )) = row
    else {
        return Ok(None);
    };

    let stored_count = u64::try_from(stored_count_i64).map_err(|_| {
        index_failed(
            "corrupted negative stored_count in stored_sessions",
            "stored_count >= 0",
            format!("stored_count={stored_count_i64}"),
            LOC,
            "rebuild the derived search index",
        )
    })?;
    let indexed_count = u64::try_from(indexed_count_i64).map_err(|_| {
        index_failed(
            "corrupted negative indexed_count in stored_sessions",
            "indexed_count >= 0",
            format!("indexed_count={indexed_count_i64}"),
            LOC,
            "rebuild the derived search index",
        )
    })?;
    let inherited = u64::try_from(inherited_i64).map_err(|_| {
        index_failed(
            "corrupted negative inherited in stored_sessions",
            "inherited >= 0",
            format!("inherited={inherited_i64}"),
            LOC,
            "rebuild the derived search index",
        )
    })?;

    Ok(Some(StoredSessionState {
        session_key,
        revision,
        stored_count,
        prefix_hash,
        header_hash,
        indexed_count,
        inherited,
        live_writer,
    }))
}

/// Apply one validated session snapshot inside an active SQLite write
/// transaction, aligning with `source-persistence.ts:622-709` (`stored_sessions`
/// revision fast-skip, incremental prefix append, header/prefix divergence
/// replacement, and fork prefix sharing).
pub(crate) fn apply_validated_session(
    conn: &Connection,
    folder: &TextFolder,
    validated: &ValidatedSessionSnapshot<'_>,
) -> Result<UpsertSessionReport, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::apply_validated_session (source-persistence.ts:622-709)";

    let mut state = read_stored_session_state(conn, validated.header.session_id.as_str())?;

    // Fast-skip unchanged complete revision when no live tail needs reconciliation
    // (`source-persistence.ts:520-528`).
    if let (Some(ref st), Some(req_rev)) = (&state, validated.revision) {
        if st.revision.as_deref() == Some(req_rev) && st.live_writer.is_none() {
            return Ok(UpsertSessionReport {
                session_key: st.session_key,
                skipped: true,
                replaced: false,
                docs_written: 0,
                stored_count: st.stored_count,
            });
        }
    }

    let mut indexed_i64: i64 = state
        .as_ref()
        .and_then(|st| i64::try_from(st.stored_count).ok())
        .unwrap_or(0);
    let mut replaced = false;

    if let Some(ref st) = state {
        let prefix_matches = indexed_i64 <= validated.stored_count_i64
            && st.header_hash == validated.header_hash
            && hash_docs_range(&validated.docs, 0, indexed_i64) == st.prefix_hash;
        if !prefix_matches {
            remove_session_by_key(conn, folder, st.session_key)?;
            state = None;
            indexed_i64 = 0;
            replaced = true;
        }
    }

    let session_key = add_session(conn, validated.header, validated.created_at_i64)?;
    let own_start = match &state {
        Some(st) => i64::try_from(st.inherited).unwrap_or(0),
        None => register_paths(
            conn,
            session_key,
            validated.header,
            validated.inherited_i64,
            &validated.docs,
        )?,
    };

    if let Some(ref st) = state {
        let prev_indexed = i64::try_from(st.indexed_count).unwrap_or(indexed_i64);
        if prev_indexed > indexed_i64 {
            remove_docs(conn, session_key, indexed_i64, OPEN_END)?;
        }
    }

    let write_from = indexed_i64.max(own_start);
    let mut docs_written: usize = 0;
    for doc in &validated.docs {
        if doc.seq < write_from {
            continue;
        }
        insert_doc(
            conn,
            folder,
            session_key,
            doc.seq,
            doc.time,
            doc.field,
            &doc.text,
        )?;
        docs_written = docs_written.saturating_add(1);
    }

    let prefix_hash = hash_docs_range(&validated.docs, 0, validated.stored_count_i64);
    conn.execute(
        "INSERT INTO stored_sessions
           (session_key, revision, stored_count, prefix_hash, header_hash, indexed_count, inherited, live_writer)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)
         ON CONFLICT (session_key) DO UPDATE SET
           revision = excluded.revision,
           stored_count = excluded.stored_count,
           prefix_hash = excluded.prefix_hash,
           header_hash = excluded.header_hash,
           indexed_count = excluded.indexed_count,
           inherited = excluded.inherited,
           live_writer = excluded.live_writer",
        params![
            session_key,
            validated.revision,
            validated.stored_count_i64,
            prefix_hash,
            validated.header_hash,
            validated.stored_count_i64,
            own_start,
        ],
    )
    .map_err(|err| {
        sqlite_index_error(
            "upsert stored_sessions progress",
            &err,
            LOC,
            "verify stored_sessions table is writable",
        )
    })?;

    Ok(UpsertSessionReport {
        session_key,
        skipped: false,
        replaced,
        docs_written,
        stored_count: u64::try_from(validated.stored_count_i64).unwrap_or(0),
    })
}

/// Reconcile a validated corpus snapshot inside an active transaction:
/// evicts absent sessions when `complete_listing` is `true`, then indexes/updates
/// all sessions in parent-before-child topological preference so forks can share
/// parent prefixes when both arrive in the same snapshot.
pub(crate) fn apply_corpus_snapshot(
    conn: &Connection,
    folder: &TextFolder,
    validated: &[ValidatedSessionSnapshot<'_>],
    complete_listing: bool,
) -> Result<ReconcileReport, SessionSearchError> {
    let present_ids: HashSet<&str> = validated
        .iter()
        .map(|s| s.header.session_id.as_str())
        .collect();

    let mut sessions_removed: usize = 0;
    if complete_listing {
        let indexed = list_indexed_sessions(conn)?;
        for (session_key, session_id) in indexed {
            if !present_ids.contains(session_id.as_str()) {
                remove_session_by_key(conn, folder, session_key)?;
                sessions_removed = sessions_removed.saturating_add(1);
            }
        }
    }

    // Order parents before children (by inherited asc, then created_at asc) so
    // forks arriving alongside their parent can share verified prefix paths.
    let mut order: Vec<usize> = (0..validated.len()).collect();
    order.sort_by(|&a, &b| {
        validated[a]
            .inherited_i64
            .cmp(&validated[b].inherited_i64)
            .then_with(|| validated[a].created_at_i64.cmp(&validated[b].created_at_i64))
            .then_with(|| {
                validated[a]
                    .header
                    .session_id
                    .as_str()
                    .cmp(validated[b].header.session_id.as_str())
            })
    });

    let mut sessions_indexed: usize = 0;
    let mut sessions_skipped: usize = 0;
    let mut sessions_replaced: usize = 0;
    let mut docs_written: usize = 0;

    for idx in order {
        let report = apply_validated_session(conn, folder, &validated[idx])?;
        if report.skipped {
            sessions_skipped = sessions_skipped.saturating_add(1);
        } else {
            sessions_indexed = sessions_indexed.saturating_add(1);
        }
        if report.replaced {
            sessions_replaced = sessions_replaced.saturating_add(1);
        }
        docs_written = docs_written.saturating_add(report.docs_written);
    }

    Ok(ReconcileReport {
        sessions_indexed,
        sessions_skipped,
        sessions_replaced,
        sessions_removed,
        docs_written,
    })
}

/// Remove one session by its public `SessionId` inside an active transaction.
/// Returns `true` if the session existed.
pub(crate) fn remove_session_by_id(
    conn: &Connection,
    folder: &TextFolder,
    session_id: &SessionId,
) -> Result<bool, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::remove_session_by_id (writer.ts:152-164)";
    let key: Option<i64> = conn
        .query_row(
            "SELECT session_key FROM sessions WHERE session_id = ?1",
            [session_id.as_str()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|err| {
            sqlite_index_error(
                "lookup session_key for removal",
                &err,
                LOC,
                "verify sessions table exists",
            )
        })?;
    let Some(session_key) = key else {
        return Ok(false);
    };
    remove_session_by_key(conn, folder, session_key)?;
    Ok(true)
}

/// Insert a session header once without changing an existing `session_key`
/// (`writer.ts:74-81`).
fn add_session(
    conn: &Connection,
    header: &SessionMetadata,
    created_at_i64: i64,
) -> Result<i64, SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::add_session (writer.ts:74-81)";
    conn.execute(
        "INSERT INTO sessions (session_id, cwd, created_at, origin, parent_session)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (session_id) DO NOTHING",
        params![
            header.session_id.as_str(),
            header.cwd.as_deref(),
            created_at_i64,
            header.origin.as_deref(),
            header.parent_session.as_ref().map(SessionId::as_str),
        ],
    )
    .map_err(|err| {
        sqlite_index_error(
            "insert session header",
            &err,
            LOC,
            "verify sessions table is writable",
        )
    })?;
    conn.query_row(
        "SELECT session_key FROM sessions WHERE session_id = ?1",
        [header.session_id.as_str()],
        |r| r.get::<_, i64>(0),
    )
    .map_err(|err| {
        sqlite_index_error(
            "read inserted session_key",
            &err,
            LOC,
            "verify sessions table is readable",
        )
    })
}

/// Register a session's history paths, sharing a verified parent prefix when
/// `parent_session` and `inherited > 0` match (`source-persistence.ts:697-709`).
fn register_paths(
    conn: &Connection,
    session_key: i64,
    header: &SessionMetadata,
    inherited: i64,
    docs: &[PreparedDoc],
) -> Result<i64, SessionSearchError> {
    let mut paths: Vec<(i64, i64)> = vec![(session_key, OPEN_END)];
    let mut own_start: i64 = 0;

    if inherited > 0 {
        if let Some(ref parent_id) = header.parent_session {
            if let Some(parent) = read_stored_session_state(conn, parent_id.as_str())? {
                let parent_stored = i64::try_from(parent.stored_count).unwrap_or(-1);
                if parent_stored == inherited
                    && hash_docs_range(docs, 0, inherited) == parent.prefix_hash
                {
                    for (owner, end_seq) in read_session_paths(conn, parent.session_key)? {
                        paths.push((owner, end_seq.min(inherited)));
                    }
                    own_start = inherited;
                }
            }
        }
    }

    set_paths(conn, session_key, &paths)?;
    Ok(own_start)
}

fn set_paths(
    conn: &Connection,
    session_key: i64,
    paths: &[(i64, i64)],
) -> Result<(), SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::set_paths (writer.ts:88-92)";
    let mut stmt = conn
        .prepare("INSERT OR REPLACE INTO paths (owner, session_key, end_seq) VALUES (?1, ?2, ?3)")
        .map_err(|err| {
            sqlite_index_error(
                "prepare write-path statement",
                &err,
                LOC,
                "verify paths table exists",
            )
        })?;
    for &(owner, end_seq) in paths {
        stmt.execute(params![owner, session_key, end_seq])
            .map_err(|err| {
                sqlite_index_error(
                    "write session history path",
                    &err,
                    LOC,
                    "verify paths table is writable",
                )
            })?;
    }
    refresh_title(conn, session_key)
}

fn read_session_paths(
    conn: &Connection,
    session_key: i64,
) -> Result<Vec<(i64, i64)>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::read_session_paths (writer.ts:99-102)";
    let mut stmt = conn
        .prepare("SELECT owner, end_seq FROM paths WHERE session_key = ?1")
        .map_err(|err| {
            sqlite_index_error(
                "prepare session-paths query",
                &err,
                LOC,
                "verify paths table exists",
            )
        })?;
    let rows = stmt
        .query_map([session_key], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))
        .map_err(|err| {
            sqlite_index_error(
                "query session history paths",
                &err,
                LOC,
                "verify paths table is readable",
            )
        })?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|err| {
            sqlite_index_error(
                "read session history path row",
                &err,
                LOC,
                "verify paths columns are integers",
            )
        })?);
    }
    Ok(out)
}

/// Insert one document into `docs` (plain UTF-8 text; `compressDocBytes = 0`)
/// and update either `titles` (for `Title`) or `docs_fts` + `cjk_fts` postings
/// (`writer.ts:112-122,189-202`).
fn insert_doc(
    conn: &Connection,
    folder: &TextFolder,
    owner: i64,
    seq: i64,
    time: i64,
    field: SessionSearchField,
    text: &str,
) -> Result<i64, SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::insert_doc (writer.ts:189-202)";
    let field_code = i64::from(field.code());
    conn.execute(
        "INSERT INTO docs (owner, seq, time, field, text) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![owner, seq, time, field_code, text],
    )
    .map_err(|err| {
        sqlite_index_error(
            "insert doc row",
            &err,
            LOC,
            "verify docs table is writable",
        )
    })?;
    let doc_id = conn.last_insert_rowid();

    if field == SessionSearchField::Title {
        conn.execute(
            "INSERT INTO titles (session_key, doc_id)
             SELECT p.session_key, ?1 FROM paths AS p
             LEFT JOIN titles AS t ON t.session_key = p.session_key
             LEFT JOIN docs AS current ON current.doc_id = t.doc_id
             WHERE p.owner = ?2 AND ?3 < p.end_seq AND (current.seq IS NULL OR current.seq < ?4)
             ON CONFLICT (session_key) DO UPDATE SET doc_id = excluded.doc_id",
            params![doc_id, owner, seq, seq],
        )
        .map_err(|err| {
            sqlite_index_error(
                "update derived titles",
                &err,
                LOC,
                "verify titles table is writable",
            )
        })?;
    } else {
        // Reuse pure-logic fold_text + cjk_grams from harness-session-search.
        let folded = folder.fold_text(text);
        conn.execute(
            "INSERT INTO docs_fts (rowid, text) VALUES (?1, ?2)",
            params![doc_id, folded],
        )
        .map_err(|err| {
            sqlite_index_error(
                "insert trigram postings into docs_fts",
                &err,
                LOC,
                "verify docs_fts virtual table is writable",
            )
        })?;
        let grams = cjk_grams(&folded);
        if !grams.is_empty() {
            conn.execute(
                "INSERT INTO cjk_fts (rowid, grams) VALUES (?1, ?2)",
                params![doc_id, grams],
            )
            .map_err(|err| {
                sqlite_index_error(
                    "insert CJK bigram postings into cjk_fts",
                    &err,
                    LOC,
                    "verify cjk_fts virtual table is writable",
                )
            })?;
        }
    }

    Ok(doc_id)
}

/// Remove an owner's docs in `[from_seq, end_seq)`, deleting their FTS5
/// postings first and re-deriving affected session titles (`writer.ts:130-144`).
fn remove_docs(
    conn: &Connection,
    owner: i64,
    from_seq: i64,
    end_seq: i64,
) -> Result<(), SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::remove_docs (writer.ts:130-144)";
    let removed: Vec<(i64, i64)> = {
        let mut stmt = conn
            .prepare("SELECT doc_id, field FROM docs WHERE owner = ?1 AND seq >= ?2 AND seq < ?3")
            .map_err(|err| {
                sqlite_index_error(
                    "prepare removed-docs query",
                    &err,
                    LOC,
                    "verify docs table exists",
                )
            })?;
        let rows = stmt
            .query_map(params![owner, from_seq, end_seq], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(|err| {
                sqlite_index_error(
                    "query docs to remove",
                    &err,
                    LOC,
                    "verify docs table is readable",
                )
            })?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|err| {
                sqlite_index_error(
                    "read removed doc row",
                    &err,
                    LOC,
                    "verify docs columns are integers",
                )
            })?);
        }
        list
    };

    {
        let mut del_tri = conn
            .prepare("DELETE FROM docs_fts WHERE rowid = ?1")
            .map_err(|err| {
                sqlite_index_error(
                    "prepare delete-trigrams statement",
                    &err,
                    LOC,
                    "verify docs_fts exists",
                )
            })?;
        let mut del_cjk = conn
            .prepare("DELETE FROM cjk_fts WHERE rowid = ?1")
            .map_err(|err| {
                sqlite_index_error(
                    "prepare delete-bigrams statement",
                    &err,
                    LOC,
                    "verify cjk_fts exists",
                )
            })?;
        for (doc_id, field) in removed {
            if field == 0 {
                continue;
            }
            del_tri.execute([doc_id]).map_err(|err| {
                sqlite_index_error(
                    "delete trigram posting from docs_fts",
                    &err,
                    LOC,
                    "verify docs_fts supports contentless_delete",
                )
            })?;
            del_cjk.execute([doc_id]).map_err(|err| {
                sqlite_index_error(
                    "delete CJK posting from cjk_fts",
                    &err,
                    LOC,
                    "verify cjk_fts supports contentless_delete",
                )
            })?;
        }
    }

    conn.execute(
        "DELETE FROM docs WHERE owner = ?1 AND seq >= ?2 AND seq < ?3",
        params![owner, from_seq, end_seq],
    )
    .map_err(|err| {
        sqlite_index_error(
            "delete docs in sequence range",
            &err,
            LOC,
            "verify docs table is writable",
        )
    })?;

    let affected: Vec<i64> = {
        let mut stmt = conn
            .prepare("SELECT session_key FROM paths WHERE owner = ?1")
            .map_err(|err| {
                sqlite_index_error(
                    "prepare affected-sessions query",
                    &err,
                    LOC,
                    "verify paths table exists",
                )
            })?;
        let rows = stmt
            .query_map([owner], |r| r.get::<_, i64>(0))
            .map_err(|err| {
                sqlite_index_error(
                    "query affected sessions",
                    &err,
                    LOC,
                    "verify paths table is readable",
                )
            })?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|err| {
                sqlite_index_error(
                    "read affected session_key",
                    &err,
                    LOC,
                    "verify paths.session_key is integer",
                )
            })?);
        }
        list
    };
    for session_key in affected {
        refresh_title(conn, session_key)?;
    }
    Ok(())
}

/// Forget a session completely: copy any inherited docs to sharing forks first,
/// then delete paths, docs/postings, titles, stored_sessions, and sessions row
/// (`writer.ts:152-164`).
fn remove_session_by_key(
    conn: &Connection,
    folder: &TextFolder,
    session_key: i64,
) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::remove_session_by_key (writer.ts:152-164)";

    let sharing: Vec<(i64, i64)> = {
        let mut stmt = conn
            .prepare(
                "SELECT session_key, end_seq FROM paths
                 WHERE owner = ?1 AND session_key <> ?2
                 ORDER BY session_key",
            )
            .map_err(|err| {
                sqlite_index_error(
                    "prepare sharing-sessions query",
                    &err,
                    LOC,
                    "verify paths table exists",
                )
            })?;
        let rows = stmt
            .query_map(params![session_key, session_key], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(|err| {
                sqlite_index_error(
                    "query sharing sessions",
                    &err,
                    LOC,
                    "verify paths table is readable",
                )
            })?;
        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|err| {
                sqlite_index_error(
                    "read sharing session row",
                    &err,
                    LOC,
                    "verify paths columns are integers",
                )
            })?);
        }
        list
    };

    for &(child_key, end_seq) in &sharing {
        copy_docs(conn, folder, session_key, child_key, end_seq)?;
    }

    conn.execute("DELETE FROM paths WHERE owner = ?1", [session_key])
        .map_err(|err| {
            sqlite_index_error(
                "delete paths referencing removed owner",
                &err,
                LOC,
                "verify paths table is writable",
            )
        })?;

    remove_docs(conn, session_key, 0, OPEN_END)?;

    for sql in [
        "DELETE FROM paths WHERE session_key = ?1",
        "DELETE FROM titles WHERE session_key = ?1",
        "DELETE FROM stored_sessions WHERE session_key = ?1",
        "DELETE FROM sessions WHERE session_key = ?1",
    ] {
        conn.execute(sql, [session_key]).map_err(|err| {
            sqlite_index_error(
                "delete session metadata row",
                &err,
                LOC,
                "verify session tables are writable",
            )
        })?;
    }

    for &(child_key, _) in &sharing {
        refresh_title(conn, child_key)?;
    }
    Ok(())
}

/// Copy an owner's docs below `end_seq` into a sharing fork session before the
/// owner is removed (`writer.ts:180-184`, `resources/sql/index/inherited-docs.sql`).
fn copy_docs(
    conn: &Connection,
    folder: &TextFolder,
    owner: i64,
    target_session_key: i64,
    end_seq: i64,
) -> Result<(), SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::copy_docs (writer.ts:180-184)";
    let rows: Vec<(i64, i64, i64, String)> = {
        let mut stmt = conn
            .prepare(
                "SELECT d.seq, d.time, d.field, d.text FROM docs AS d
                 WHERE d.owner = ?1 AND d.seq < ?2 AND NOT EXISTS (
                   SELECT 1 FROM paths AS p
                   JOIN docs AS held ON held.owner = p.owner AND held.seq = d.seq AND held.seq < p.end_seq
                   WHERE p.session_key = ?3 AND p.owner <> ?4
                 )
                 ORDER BY d.doc_id",
            )
            .map_err(|err| {
                sqlite_index_error(
                    "prepare inherited-docs query",
                    &err,
                    LOC,
                    "verify docs and paths tables exist",
                )
            })?;
        let mapped = stmt
            .query_map(params![owner, end_seq, target_session_key, owner], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            })
            .map_err(|err| {
                sqlite_index_error(
                    "query inherited docs",
                    &err,
                    LOC,
                    "verify docs and paths tables are readable",
                )
            })?;
        let mut list = Vec::new();
        for item in mapped {
            list.push(item.map_err(|err| {
                sqlite_index_error(
                    "read inherited doc row",
                    &err,
                    LOC,
                    "verify docs row types are valid plain text",
                )
            })?);
        }
        list
    };

    for (seq, time, field_code, text) in rows {
        let code_u8 = u8::try_from(field_code).map_err(|_| {
            index_failed(
                "corrupted field code in inherited doc",
                "field code in 0..=5",
                format!("field_code={field_code}"),
                LOC,
                "rebuild the derived search index",
            )
        })?;
        let field = SessionSearchField::from_code(code_u8)?;
        insert_doc(conn, folder, target_session_key, seq, time, field, &text)?;
    }
    Ok(())
}

/// Point `titles` at the session's latest title doc along its paths
/// (`writer.ts:167-174`).
fn refresh_title(conn: &Connection, session_key: i64) -> Result<(), SessionSearchError> {
    const LOC: &str = "harness-session-search-sqlite::writer::refresh_title (writer.ts:167-174)";
    let latest: Option<i64> = conn
        .query_row(
            "SELECT d.doc_id FROM paths AS p
             JOIN docs AS d ON d.owner = p.owner AND d.seq < p.end_seq AND d.field = 0
             WHERE p.session_key = ?1
             ORDER BY d.seq DESC, d.doc_id DESC
             LIMIT 1",
            [session_key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|err| {
            sqlite_index_error(
                "query latest session title",
                &err,
                LOC,
                "verify paths and docs tables exist",
            )
        })?;
    match latest {
        None => {
            conn.execute("DELETE FROM titles WHERE session_key = ?1", [session_key])
                .map_err(|err| {
                    sqlite_index_error(
                        "delete stale title pointer",
                        &err,
                        LOC,
                        "verify titles table is writable",
                    )
                })?;
        }
        Some(doc_id) => {
            conn.execute(
                "INSERT INTO titles (session_key, doc_id) VALUES (?1, ?2)
                 ON CONFLICT (session_key) DO UPDATE SET doc_id = excluded.doc_id",
                params![session_key, doc_id],
            )
            .map_err(|err| {
                sqlite_index_error(
                    "write latest title pointer",
                    &err,
                    LOC,
                    "verify titles table is writable",
                )
            })?;
        }
    }
    Ok(())
}

fn list_indexed_sessions(conn: &Connection) -> Result<Vec<(i64, String)>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::list_indexed_sessions (resources/sql/persistence/indexed-sessions.sql)";
    let mut stmt = conn
        .prepare("SELECT session_key, session_id FROM sessions")
        .map_err(|err| {
            sqlite_index_error(
                "prepare indexed-sessions query",
                &err,
                LOC,
                "verify sessions table exists",
            )
        })?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
        .map_err(|err| {
            sqlite_index_error(
                "query indexed sessions",
                &err,
                LOC,
                "verify sessions table is readable",
            )
        })?;
    let mut list = Vec::new();
    for item in rows {
        list.push(item.map_err(|err| {
            sqlite_index_error(
                "read indexed session row",
                &err,
                LOC,
                "verify sessions columns are valid",
            )
        })?);
    }
    Ok(list)
}

/// Read `search_meta` `(source_tag, options_key)` if present (`resources/sql/db/read-meta.sql`).
pub(crate) fn read_search_meta(
    conn: &Connection,
) -> Result<Option<(String, String)>, SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::read_search_meta (resources/sql/db/read-meta.sql)";
    conn.query_row(
        "SELECT source_tag, options_key FROM search_meta WHERE singleton = 1",
        [],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
    )
    .optional()
    .map_err(|err| {
        sqlite_index_error(
            "read search_meta singleton",
            &err,
            LOC,
            "verify search_meta table exists",
        )
    })
}

/// Write `search_meta` `(source_tag, options_key)` (`resources/sql/db/write-meta.sql`).
pub(crate) fn write_search_meta(
    conn: &Connection,
    source_tag: &str,
    options_key: &str,
) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::write_search_meta (resources/sql/db/write-meta.sql)";
    conn.execute(
        "INSERT INTO search_meta (singleton, source_tag, options_key) VALUES (1, ?1, ?2)
         ON CONFLICT (singleton) DO UPDATE SET source_tag = excluded.source_tag, options_key = excluded.options_key",
        params![source_tag, options_key],
    )
    .map_err(|err| {
        sqlite_index_error(
            "write search_meta singleton",
            &err,
            LOC,
            "verify search_meta table is writable",
        )
    })?;
    Ok(())
}

/// Register this provider instance in `writers` (`resources/sql/db/add-writer.sql`).
pub(crate) fn add_writer(
    conn: &Connection,
    instance: &str,
    pid: u32,
) -> Result<(), SessionSearchError> {
    const LOC: &str =
        "harness-session-search-sqlite::writer::add_writer (resources/sql/db/add-writer.sql)";
    conn.execute(
        "INSERT OR REPLACE INTO writers (instance, pid) VALUES (?1, ?2)",
        params![instance, i64::from(pid)],
    )
    .map_err(|err| {
        sqlite_index_error(
            "register writer instance",
            &err,
            LOC,
            "verify writers table is writable",
        )
    })?;
    Ok(())
}

/// Remove this provider instance from `writers` (`resources/sql/db/remove-writer.sql`).
pub(crate) fn remove_writer(conn: &Connection, instance: &str) {
    let _ = conn.execute("DELETE FROM writers WHERE instance = ?1", [instance]);
}
