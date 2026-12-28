//! Pure-`std` in-memory session full-text search index with explicit typestate `close(self)`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/searcher.ts:27-313`
//!     (`SearchWeights`, `better`, `rank`, cross-session best/content selection,
//!     `preferContentExcerpt`, `withinSession`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:171-208,302-406,582-625`
//!     (`Config` defaults & validation, `capabilities`, `stream`, `searchSession`, `close`,
//!     `resolveConfig`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/writer.ts:50-175`
//!     (`IndexedSessionHeader`, `addSession`, `addEvent`, `removeDocs`, `removeSession`,
//!     latest title refresh)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `close(self) -> ClosedSessionSearchIndex` so closed handles fail deterministically
//!     with `SESSION_SEARCH_CLOSED`)
//!   - `AGENTS.md` §4 Invariant #1 (read-only search over logged session metadata/events)
//!   - `AGENTS.md` §6 (manual redacted `Debug` so stored session text never leaks into logs/errors)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use harness_types::SessionId;

use crate::error::{SessionSearchError, SessionSearchErrorCode};
use crate::matching::{build_excerpt, compile_query, match_score, match_text};
use crate::query_plan::{
    resolve_session_search_query, resolve_within_search_query, SearchQueryPlanConfig,
};
use crate::text::{clean_text, TextFolder};
use crate::types::{
    SessionSearchCapabilities, SessionSearchField, SessionSearchMatch, SessionSearchOptions,
    SessionSearchQuery, SessionSearchResult, SessionSearchSessionHit, SessionSearchStreamFrame,
    SessionSearchWithinQuery, SessionSearchWithinResult, SESSION_SEARCH_FIELDS,
};

/// Default hit limit when a query omits `limit` (`index.ts:190`).
pub const DEFAULT_SEARCH_LIMIT: usize = 20;
/// Default maximum accepted `limit` (`index.ts:192`).
pub const DEFAULT_MAX_LIMIT: usize = 100;
/// Absolute ceiling for `max_limit` (`index.ts:192`).
pub const MAX_ALLOWED_LIMIT: usize = 1_000;
/// Default excerpt length in Unicode code points (`index.ts:194`).
pub const DEFAULT_SNIPPET_CHARS: usize = 160;
/// Minimum configured `snippet_chars` (`index.ts:194`).
pub const MIN_SNIPPET_CHARS: usize = 16;
/// Maximum configured `snippet_chars` (`index.ts:194`).
pub const MAX_SNIPPET_CHARS: usize = 4_096;
/// Default maximum indexed sessions in memory (`own-design` DoS cap).
pub const DEFAULT_MAX_SESSIONS: usize = 10_000;
/// Default maximum indexed documents in memory (`own-design` DoS cap).
pub const DEFAULT_MAX_DOCS: usize = 200_000;
/// Default maximum raw UTF-8 byte size per indexed document (`index.ts:178`, `own-design` DoS cap).
pub const DEFAULT_MAX_DOC_BYTES: usize = 1_048_576;

/// Relative ranking weight of each semantic field (`searcher.ts:27-40`, `index.ts:182-189`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SearchWeights {
    /// Weight of `title` matches (default `4.0`).
    pub title: f64,
    /// Weight of `prompt` matches (default `3.0`).
    pub prompt: f64,
    /// Weight of `response` matches (default `2.0`).
    pub response: f64,
    /// Weight of `thinking` matches (default `1.0`).
    pub thinking: f64,
    /// Weight of `tool-call` matches (default `1.5`).
    pub tool_call: f64,
    /// Weight of `tool-result` matches (default `0.5`).
    pub tool_result: f64,
}

impl Default for SearchWeights {
    fn default() -> Self {
        Self {
            title: 4.0,
            prompt: 3.0,
            response: 2.0,
            thinking: 1.0,
            tool_call: 1.5,
            tool_result: 0.5,
        }
    }
}

impl SearchWeights {
    /// Look up the weight for a semantic field.
    pub const fn weight_for(self, field: SessionSearchField) -> f64 {
        match field {
            SessionSearchField::Title => self.title,
            SessionSearchField::Prompt => self.prompt,
            SessionSearchField::Response => self.response,
            SessionSearchField::Thinking => self.thinking,
            SessionSearchField::ToolCall => self.tool_call,
            SessionSearchField::ToolResult => self.tool_result,
        }
    }

    fn validate(self) -> Result<(), SessionSearchError> {
        let all = [
            ("title", self.title),
            ("prompt", self.prompt),
            ("response", self.response),
            ("thinking", self.thinking),
            ("tool_call", self.tool_call),
            ("tool_result", self.tool_result),
        ];
        for (name, val) in all {
            if !val.is_finite() || val < 0.0 {
                return Err(SessionSearchError::new(
                    SessionSearchErrorCode::SessionSearchInvalidConfig,
                    format!("search weight `{name}` must be a finite non-negative number"),
                    "finite f64 >= 0.0",
                    format!("{val}"),
                    "harness-session-search::index::SearchWeights::validate (upstream: index.ts:147,182-189)",
                    "configure non-negative finite weights for all fields",
                ));
            }
        }
        Ok(())
    }
}

/// Configuration for [`InMemorySessionSearchIndex`] (`index.ts:171-208,582-625`).
#[derive(Debug, Clone, PartialEq)]
pub struct InMemorySearchConfig {
    /// Fields indexed and searchable (defaults to title, prompt, response, thinking, tool-call).
    pub indexed_fields: Vec<SessionSearchField>,
    /// Fields searched when a query omits `fields`.
    pub default_fields: Vec<SessionSearchField>,
    /// Relative field weights.
    pub weights: SearchWeights,
    /// Default hit limit (default `20`).
    pub default_limit: usize,
    /// Maximum accepted hit limit (default `100`, max `1000`).
    pub max_limit: usize,
    /// Excerpt length in Unicode code points (default `160`, range `16..=4096`).
    pub snippet_chars: usize,
    /// Maximum sessions allowed in memory (`own-design` DoS cap).
    pub max_sessions: usize,
    /// Maximum documents allowed in memory (`own-design` DoS cap).
    pub max_docs: usize,
    /// Maximum raw UTF-8 byte length per document (`own-design` DoS cap).
    pub max_doc_bytes: usize,
}

impl Default for InMemorySearchConfig {
    fn default() -> Self {
        let defaults = vec![
            SessionSearchField::Title,
            SessionSearchField::Prompt,
            SessionSearchField::Response,
            SessionSearchField::Thinking,
            SessionSearchField::ToolCall,
        ];
        Self {
            indexed_fields: defaults.clone(),
            default_fields: defaults,
            weights: SearchWeights::default(),
            default_limit: DEFAULT_SEARCH_LIMIT,
            max_limit: DEFAULT_MAX_LIMIT,
            snippet_chars: DEFAULT_SNIPPET_CHARS,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_docs: DEFAULT_MAX_DOCS,
            max_doc_bytes: DEFAULT_MAX_DOC_BYTES,
        }
    }
}

impl InMemorySearchConfig {
    /// Validate configuration and canonicalize field lists in upstream display order
    /// (`index.ts:582-605`).
    pub fn validate(mut self) -> Result<Self, SessionSearchError> {
        let location =
            "harness-session-search::index::InMemorySearchConfig::validate (upstream: index.ts:582-605)";
        self.weights.validate()?;

        let indexed_set: HashSet<SessionSearchField> =
            self.indexed_fields.iter().copied().collect();
        let indexed_fields: Vec<SessionSearchField> = SESSION_SEARCH_FIELDS
            .iter()
            .copied()
            .filter(|f| indexed_set.contains(f))
            .collect();

        let default_set: HashSet<SessionSearchField> =
            self.default_fields.iter().copied().collect();
        let default_fields: Vec<SessionSearchField> = SESSION_SEARCH_FIELDS
            .iter()
            .copied()
            .filter(|f| default_set.contains(f) && indexed_set.contains(f))
            .collect();

        if default_fields.is_empty() {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidConfig,
                "default_fields selects no indexed field",
                "non-empty intersection of default_fields and indexed_fields",
                "empty effective default_fields",
                location,
                "include at least one indexed field in default_fields",
            ));
        }
        if self.max_limit == 0 || self.max_limit > MAX_ALLOWED_LIMIT {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidConfig,
                format!("max_limit must be in 1..={MAX_ALLOWED_LIMIT}"),
                format!("1..={MAX_ALLOWED_LIMIT}"),
                format!("{}", self.max_limit),
                location,
                "set max_limit between 1 and 1000",
            ));
        }
        if self.default_limit == 0 || self.default_limit > self.max_limit {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidConfig,
                "default_limit must be in 1..=max_limit",
                format!("1..={}", self.max_limit),
                format!("{}", self.default_limit),
                location,
                "set default_limit between 1 and max_limit",
            ));
        }
        if !(MIN_SNIPPET_CHARS..=MAX_SNIPPET_CHARS).contains(&self.snippet_chars) {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidConfig,
                format!("snippet_chars must be in {MIN_SNIPPET_CHARS}..={MAX_SNIPPET_CHARS}"),
                format!("{MIN_SNIPPET_CHARS}..={MAX_SNIPPET_CHARS}"),
                format!("{}", self.snippet_chars),
                location,
                "set snippet_chars between 16 and 4096",
            ));
        }
        if self.max_sessions == 0 || self.max_docs == 0 || self.max_doc_bytes == 0 {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidConfig,
                "capacity bounds max_sessions, max_docs, and max_doc_bytes must be positive",
                "positive capacity bounds",
                format!(
                    "max_sessions={}, max_docs={}, max_doc_bytes={}",
                    self.max_sessions, self.max_docs, self.max_doc_bytes
                ),
                location,
                "configure positive capacity bounds",
            ));
        }

        self.indexed_fields = indexed_fields;
        self.default_fields = default_fields;
        Ok(self)
    }

    fn plan_config(&self) -> SearchQueryPlanConfig {
        SearchQueryPlanConfig {
            indexed_fields: self.indexed_fields.clone(),
            default_fields: self.default_fields.clone(),
            default_limit: self.default_limit,
            max_limit: self.max_limit,
        }
    }
}

/// Session metadata registered in [`InMemorySessionSearchIndex`] (`writer.ts:50-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMetadata {
    /// Session identity.
    pub session_id: SessionId,
    /// Optional fallback/known display title.
    pub title: Option<String>,
    /// Canonical working directory recorded on the session header.
    pub cwd: Option<String>,
    /// Session creation timestamp in Unix epoch milliseconds.
    pub created_at: u64,
    /// Session origin (`None` for ordinary top-level sessions).
    pub origin: Option<String>,
    /// Direct parent session identity (`None` for root sessions).
    pub parent_session: Option<SessionId>,
}

/// Document input added to [`InMemorySessionSearchIndex`] (`writer.ts:109-121`).
///
/// Manual `Debug` redacts `text` (prints byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct IndexedDocumentInput {
    /// Owning session identity (must already be registered via `upsert_session`).
    pub session_id: SessionId,
    /// Semantic field kind.
    pub field: SessionSearchField,
    /// Event sequence in the session log, or `None` for metadata without a sequence.
    pub seq: Option<u64>,
    /// Event or title timestamp in Unix epoch milliseconds.
    pub time: u64,
    /// Raw extracted text (cleaned with `clean_text` on insertion).
    pub text: String,
}

impl fmt::Debug for IndexedDocumentInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexedDocumentInput")
            .field("session_id", &self.session_id)
            .field("field", &self.field)
            .field("seq", &self.seq)
            .field("time", &self.time)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Stored document entry; manual `Debug` redacts stored text.
#[derive(Clone)]
struct StoredDoc {
    doc_id: u64,
    session_id: SessionId,
    field: SessionSearchField,
    seq: Option<u64>,
    time: u64,
    text: String,
}

impl fmt::Debug for StoredDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredDoc")
            .field("doc_id", &self.doc_id)
            .field("session_id", &self.session_id)
            .field("field", &self.field)
            .field("seq", &self.seq)
            .field("time", &self.time)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Stored session header with monotonic insertion key (`writer.ts:50-85`).
#[derive(Clone)]
struct StoredSession {
    session_key: u64,
    meta: SessionMetadata,
    /// Latest `Title` document text if any title doc exists, overriding `meta.title`.
    latest_title_doc: Option<String>,
}

impl StoredSession {
    fn effective_title(&self) -> Option<&str> {
        self.latest_title_doc
            .as_deref()
            .or(self.meta.title.as_deref())
    }
}

impl fmt::Debug for StoredSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredSession")
            .field("session_key", &self.session_key)
            .field("session_id", &self.meta.session_id)
            .field("has_title", &self.effective_title().is_some())
            .field("has_cwd", &self.meta.cwd.is_some())
            .field("created_at", &self.meta.created_at)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct ScoredDoc<'a> {
    doc: &'a StoredDoc,
    score: f64,
}

impl<'a> ScoredDoc<'a> {
    /// Upstream `better(left, right)` comparator (`searcher.ts:96-98`), with deterministic
    /// `doc_id` tie-break.
    fn is_better_than(&self, other: &Self) -> bool {
        match self.score.total_cmp(&other.score) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Equal => {
                if self.doc.time != other.doc.time {
                    self.doc.time > other.doc.time
                } else {
                    self.doc.doc_id > other.doc.doc_id
                }
            }
        }
    }
}

/// Pure-`std` in-memory session full-text search index.
///
/// Annotated `#[must_use]` with consuming [`Self::close`] per `AGENTS.md` §4 Invariant #4.
#[must_use = "explicitly finalize InMemorySessionSearchIndex via close(self)"]
pub struct InMemorySessionSearchIndex {
    config: InMemorySearchConfig,
    folder: TextFolder,
    next_session_key: u64,
    next_doc_id: u64,
    sessions: HashMap<SessionId, StoredSession>,
    docs: BTreeMap<u64, StoredDoc>,
    session_docs: HashMap<SessionId, Vec<u64>>,
}

impl fmt::Debug for InMemorySessionSearchIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemorySessionSearchIndex")
            .field("sessions_count", &self.sessions.len())
            .field("docs_count", &self.docs.len())
            .field("indexed_fields", &self.config.indexed_fields)
            .field("max_limit", &self.config.max_limit)
            .finish()
    }
}

impl InMemorySessionSearchIndex {
    /// Construct a new validated in-memory search index.
    pub fn new(config: InMemorySearchConfig) -> Result<Self, SessionSearchError> {
        let config = config.validate()?;
        Ok(Self {
            config,
            folder: TextFolder::new(),
            next_session_key: 0,
            next_doc_id: 0,
            sessions: HashMap::new(),
            docs: BTreeMap::new(),
            session_docs: HashMap::new(),
        })
    }

    /// Construct an index using upstream-aligned default configuration.
    pub fn with_defaults() -> Self {
        Self {
            config: InMemorySearchConfig::default(),
            folder: TextFolder::new(),
            next_session_key: 0,
            next_doc_id: 0,
            sessions: HashMap::new(),
            docs: BTreeMap::new(),
            session_docs: HashMap::new(),
        }
    }

    /// Report current static capabilities and availability (`index.ts:302-308`).
    pub fn capabilities(&self) -> SessionSearchCapabilities {
        SessionSearchCapabilities {
            enabled: true,
            indexed_fields: self.config.indexed_fields.clone(),
            max_limit: self.config.max_limit,
        }
    }

    /// Number of indexed sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Number of stored documents.
    pub fn document_count(&self) -> usize {
        self.docs.len()
    }

    /// Insert or update a session's metadata (`writer.ts:74-81`).
    ///
    /// Preserves the original `session_key` when updating an existing session.
    pub fn upsert_session(&mut self, meta: SessionMetadata) -> Result<(), SessionSearchError> {
        let location = "harness-session-search::index::InMemorySessionSearchIndex::upsert_session";
        if let Some(existing) = self.sessions.get_mut(&meta.session_id) {
            existing.meta = meta;
            return Ok(());
        }
        if self.sessions.len() >= self.config.max_sessions {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                format!(
                    "session capacity limit ({}) reached",
                    self.config.max_sessions
                ),
                format!("sessions < {}", self.config.max_sessions),
                format!("{} sessions", self.sessions.len()),
                location,
                "remove old sessions or increase max_sessions",
            ));
        }
        let next_key = self.next_session_key.checked_add(1).ok_or_else(|| {
            SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                "session_key counter overflow",
                "session_key < u64::MAX",
                "u64::MAX",
                location,
                "recreate the in-memory index",
            )
        })?;
        self.next_session_key = next_key;
        let id = meta.session_id.clone();
        self.sessions.insert(
            id.clone(),
            StoredSession {
                session_key: next_key,
                meta,
                latest_title_doc: None,
            },
        );
        self.session_docs.entry(id).or_default();
        Ok(())
    }

    /// Remove a session and all of its documents (`writer.ts:152-164`).
    ///
    /// Returns `true` if the session existed.
    pub fn remove_session(&mut self, session_id: &SessionId) -> bool {
        let existed = self.sessions.remove(session_id).is_some();
        if let Some(doc_ids) = self.session_docs.remove(session_id) {
            for doc_id in doc_ids {
                self.docs.remove(&doc_id);
            }
        }
        existed
    }

    /// Add one searchable document for an existing session (`writer.ts:109-122`).
    ///
    /// Returns `Ok(None)` if the field is not configured as indexed or `clean_text` is empty;
    /// otherwise returns `Ok(Some(doc_id))`.
    pub fn add_document(
        &mut self,
        input: IndexedDocumentInput,
    ) -> Result<Option<u64>, SessionSearchError> {
        let location = "harness-session-search::index::InMemorySessionSearchIndex::add_document";
        if !self.sessions.contains_key(&input.session_id) {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchSessionNotFound,
                format!("session \"{}\" is not registered", input.session_id),
                "registered session_id",
                "unknown session_id",
                location,
                "call upsert_session before adding documents for a session",
            ));
        }
        if input.text.len() > self.config.max_doc_bytes {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                format!(
                    "document exceeds max_doc_bytes ({})",
                    self.config.max_doc_bytes
                ),
                format!("text <= {} UTF-8 bytes", self.config.max_doc_bytes),
                format!("{} bytes", input.text.len()),
                location,
                "truncate document text with truncate_utf8 before indexing",
            ));
        }
        if !self.config.indexed_fields.contains(&input.field) {
            return Ok(None);
        }
        let cleaned = clean_text(&input.text);
        if cleaned.is_empty() {
            return Ok(None);
        }
        if self.docs.len() >= self.config.max_docs {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                format!("document capacity limit ({}) reached", self.config.max_docs),
                format!("docs < {}", self.config.max_docs),
                format!("{} docs", self.docs.len()),
                location,
                "remove old sessions/documents or increase max_docs",
            ));
        }
        let doc_id = self.next_doc_id.checked_add(1).ok_or_else(|| {
            SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                "doc_id counter overflow",
                "doc_id < u64::MAX",
                "u64::MAX",
                location,
                "recreate the in-memory index",
            )
        })?;
        self.next_doc_id = doc_id;
        let session_id = input.session_id.clone();
        let is_title = input.field == SessionSearchField::Title;

        self.docs.insert(
            doc_id,
            StoredDoc {
                doc_id,
                session_id: session_id.clone(),
                field: input.field,
                seq: input.seq,
                time: input.time,
                text: cleaned,
            },
        );
        self.session_docs
            .entry(session_id.clone())
            .or_default()
            .push(doc_id);

        if is_title {
            self.refresh_latest_title(&session_id);
        }

        Ok(Some(doc_id))
    }

    /// Remove a single document by `doc_id` and refresh the session's latest title if needed.
    pub fn remove_document(&mut self, doc_id: u64) -> bool {
        let Some(removed) = self.docs.remove(&doc_id) else {
            return false;
        };
        if let Some(list) = self.session_docs.get_mut(&removed.session_id) {
            list.retain(|&id| id != doc_id);
        }
        if removed.field == SessionSearchField::Title {
            self.refresh_latest_title(&removed.session_id);
        }
        true
    }

    /// Remove a session's documents whose `seq` falls in `[from_seq, end_seq_exclusive)`
    /// (`writer.ts:129-144`). Returns the number of removed documents.
    pub fn remove_documents_in_seq_range(
        &mut self,
        session_id: &SessionId,
        from_seq: u64,
        end_seq_exclusive: Option<u64>,
    ) -> usize {
        let Some(doc_ids) = self.session_docs.get_mut(session_id) else {
            return 0;
        };
        let mut removed_ids = Vec::new();
        let mut saw_title = false;
        doc_ids.retain(|&id| {
            let matches_range = self.docs.get(&id).is_some_and(|doc| {
                doc.seq.is_some_and(|s| {
                    s >= from_seq && end_seq_exclusive.is_none_or(|end| s < end)
                })
            });
            if matches_range {
                removed_ids.push(id);
                false
            } else {
                true
            }
        });
        for id in &removed_ids {
            if let Some(doc) = self.docs.remove(id) {
                if doc.field == SessionSearchField::Title {
                    saw_title = true;
                }
            }
        }
        if saw_title {
            self.refresh_latest_title(session_id);
        }
        removed_ids.len()
    }

    fn refresh_latest_title(&mut self, session_id: &SessionId) {
        let latest = self.session_docs.get(session_id).and_then(|ids| {
            ids.iter()
                .filter_map(|id| self.docs.get(id))
                .filter(|d| d.field == SessionSearchField::Title)
                .max_by(|a, b| {
                    a.seq
                        .unwrap_or(0)
                        .cmp(&b.seq.unwrap_or(0))
                        .then_with(|| a.time.cmp(&b.time))
                        .then_with(|| a.doc_id.cmp(&b.doc_id))
                })
                .map(|d| d.text.clone())
        });
        if let Some(sess) = self.sessions.get_mut(session_id) {
            sess.latest_title_doc = latest;
        }
    }

    /// Execute a cross-session or workspace-scoped search (`index.ts:310-340`, `searcher.ts:127-313`).
    pub fn search(
        &self,
        query: &SessionSearchQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchResult, SessionSearchError> {
        if options.is_some_and(|o| o.aborted) {
            return Err(SessionSearchError::aborted(
                "harness-session-search::index::InMemorySessionSearchIndex::search",
            ));
        }

        let spec = resolve_session_search_query(query, &self.config.plan_config())?;
        let compiled = compile_query(&spec.query, &self.folder);
        let Some(compiled) = compiled else {
            return Ok(SessionSearchResult {
                items: Vec::new(),
                has_more: false,
                complete: true,
            });
        };
        if spec.is_impossible() {
            return Ok(SessionSearchResult {
                items: Vec::new(),
                has_more: false,
                complete: true,
            });
        }

        let prefer_content = options.is_some_and(|o| o.prefer_content_excerpt);
        let ws_set: Option<HashSet<&str>> = spec
            .workspace_paths
            .as_ref()
            .map(|paths| paths.iter().map(String::as_str).collect());
        let include_set: Option<HashSet<&SessionId>> = spec
            .include_session_ids
            .as_ref()
            .map(|ids| ids.iter().collect());
        let exclude_set: Option<HashSet<&SessionId>> = spec
            .exclude_session_ids
            .as_ref()
            .map(|ids| ids.iter().collect());
        let event_field_set: HashSet<SessionSearchField> =
            spec.event_fields.iter().copied().collect();

        struct SessionBest<'a> {
            session: &'a StoredSession,
            best: ScoredDoc<'a>,
            content: Option<ScoredDoc<'a>>,
        }

        let mut ranked_sessions: Vec<SessionBest<'_>> = Vec::new();

        for session in self.sessions.values() {
            // Session-level predicates (query-plan.ts:206-234)
            if let Some(ref paths) = ws_set {
                match session.meta.cwd.as_deref() {
                    Some(cwd) if paths.contains(cwd) => {}
                    _ => continue,
                }
            }
            if spec.require_cwd && session.meta.cwd.is_none() {
                continue;
            }
            if let Some(ref inc) = include_set {
                if !inc.contains(&session.meta.session_id) {
                    continue;
                }
            }
            if let Some(ref exc) = exclude_set {
                if exc.contains(&session.meta.session_id) {
                    continue;
                }
            }
            if let Some(ref origins) = spec.origins {
                if !origins.contains(&session.meta.origin) {
                    continue;
                }
            }
            if let Some(ref parents) = spec.parent_sessions {
                if !parents.contains(&session.meta.parent_session) {
                    continue;
                }
            }
            if let Some(created_range) = spec.created_at {
                if !created_range.contains(session.meta.created_at) {
                    continue;
                }
            }

            let Some(doc_ids) = self.session_docs.get(&session.meta.session_id) else {
                continue;
            };

            let mut best: Option<ScoredDoc<'_>> = None;
            let mut content: Option<ScoredDoc<'_>> = None;

            for doc_id in doc_ids {
                let Some(doc) = self.docs.get(doc_id) else {
                    continue;
                };
                // Field predicate
                if doc.field == SessionSearchField::Title {
                    if !spec.search_title {
                        continue;
                    }
                } else if !event_field_set.contains(&doc.field) {
                    continue;
                }
                // Document time/seq predicates
                if let Some(time_range) = spec.event_time {
                    if !time_range.contains(doc.time) {
                        continue;
                    }
                }
                if let Some(seq_range) = spec.event_seq {
                    match doc.seq {
                        Some(s) if seq_range.contains(s) => {}
                        _ => continue,
                    }
                }

                let Some(tm) = match_text(&doc.text, &compiled.terms, &self.folder) else {
                    continue;
                };
                let score = match_score(&tm) * self.config.weights.weight_for(doc.field);
                let scored = ScoredDoc { doc, score };

                if best.as_ref().is_none_or(|cur| scored.is_better_than(cur)) {
                    best = Some(scored);
                }
                if prefer_content
                    && doc.field != SessionSearchField::Title
                    && content.as_ref().is_none_or(|cur| scored.is_better_than(cur))
                {
                    content = Some(scored);
                }
            }

            if let Some(best_scored) = best {
                ranked_sessions.push(SessionBest {
                    session,
                    best: best_scored,
                    content,
                });
            }
        }

        // Upstream rank(): best.score desc, best.time desc, session_key asc (searcher.ts:100-102)
        ranked_sessions.sort_by(|left, right| {
            right
                .best
                .score
                .total_cmp(&left.best.score)
                .then_with(|| right.best.doc.time.cmp(&left.best.doc.time))
                .then_with(|| left.session.session_key.cmp(&right.session.session_key))
        });

        let has_more = ranked_sessions.len() > spec.limit;
        let items: Vec<SessionSearchSessionHit> = ranked_sessions
            .into_iter()
            .take(spec.limit)
            .map(|entry| {
                // prefer_content_excerpt swaps excerpt to best content match when best is title,
                // without changing the session's rank (types.ts:213, searcher.ts:305).
                let chosen = if prefer_content
                    && entry.best.doc.field == SessionSearchField::Title
                {
                    entry.content.unwrap_or(entry.best)
                } else {
                    entry.best
                };
                let excerpt = build_excerpt(
                    &chosen.doc.text,
                    &compiled.terms,
                    self.config.snippet_chars,
                    &self.folder,
                );
                SessionSearchSessionHit {
                    session_id: entry.session.meta.session_id.clone(),
                    title: entry.session.effective_title().map(str::to_owned),
                    cwd: entry.session.meta.cwd.clone(),
                    created_at: entry.session.meta.created_at,
                    parent_session: entry.session.meta.parent_session.clone(),
                    matched: SessionSearchMatch {
                        field: chosen.doc.field,
                        seq: chosen.doc.seq,
                        time: chosen.doc.time,
                        snippet: excerpt.snippet,
                        highlights: excerpt.highlights,
                    },
                }
            })
            .collect();

        Ok(SessionSearchResult {
            items,
            has_more,
            complete: true,
        })
    }

    /// Stream cross-session results as `Matches` (when non-empty) followed by a terminal `Done`
    /// frame (`index.ts:310-340`, `searcher.ts:297-300`).
    pub fn stream(
        &self,
        query: &SessionSearchQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<Vec<SessionSearchStreamFrame>, SessionSearchError> {
        let result = self.search(query, options)?;
        let mut frames = Vec::with_capacity(2);
        if !result.items.is_empty() {
            frames.push(SessionSearchStreamFrame::Matches {
                items: result.items,
            });
        }
        frames.push(SessionSearchStreamFrame::Done {
            has_more: result.has_more,
            complete: result.complete,
            progress: None,
        });
        Ok(frames)
    }

    /// Search semantic fields within one session and return ranked highlighted matches
    /// (`index.ts:342-375`, `searcher.ts:192-215`).
    pub fn search_session(
        &self,
        query: &SessionSearchWithinQuery,
        options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchWithinResult, SessionSearchError> {
        if options.is_some_and(|o| o.aborted) {
            return Err(SessionSearchError::aborted(
                "harness-session-search::index::InMemorySessionSearchIndex::search_session",
            ));
        }

        let spec = resolve_within_search_query(query, &self.config.plan_config())?;
        let Some(session) = self.sessions.get(&spec.session_id) else {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchSessionNotFound,
                format!("session \"{}\" is not stored", spec.session_id),
                "existing indexed session_id",
                "session not found",
                "harness-session-search::index::InMemorySessionSearchIndex::search_session (upstream: index.ts:360-362)",
                "index the session via upsert_session before calling search_session",
            ));
        };

        let compiled = compile_query(&spec.query, &self.folder);
        let Some(compiled) = compiled else {
            return Ok(SessionSearchWithinResult {
                session_id: spec.session_id,
                cwd: session.meta.cwd.clone(),
                items: Vec::new(),
                has_more: false,
                complete: true,
            });
        };

        if !spec.search_title && spec.event_fields.is_empty() {
            return Ok(SessionSearchWithinResult {
                session_id: spec.session_id,
                cwd: session.meta.cwd.clone(),
                items: Vec::new(),
                has_more: false,
                complete: true,
            });
        }

        let event_field_set: HashSet<SessionSearchField> =
            spec.event_fields.iter().copied().collect();
        let mut hits: Vec<ScoredDoc<'_>> = Vec::new();

        if let Some(doc_ids) = self.session_docs.get(&spec.session_id) {
            for doc_id in doc_ids {
                let Some(doc) = self.docs.get(doc_id) else {
                    continue;
                };
                if doc.field == SessionSearchField::Title {
                    if !spec.search_title {
                        continue;
                    }
                } else if !event_field_set.contains(&doc.field) {
                    continue;
                }
                if let Some(seq_range) = spec.seq {
                    match doc.seq {
                        Some(s) if seq_range.contains(s) => {}
                        _ => continue,
                    }
                }
                if let Some(time_range) = spec.time {
                    if !time_range.contains(doc.time) {
                        continue;
                    }
                }
                let Some(tm) = match_text(&doc.text, &compiled.terms, &self.folder) else {
                    continue;
                };
                let score = match_score(&tm) * self.config.weights.weight_for(doc.field);
                hits.push(ScoredDoc { doc, score });
            }
        }

        hits.sort_by(|left, right| {
            right
                .score
                .total_cmp(&left.score)
                .then_with(|| right.doc.time.cmp(&left.doc.time))
                .then_with(|| left.doc.doc_id.cmp(&right.doc.doc_id))
        });

        let has_more = hits.len() > spec.limit;
        let items: Vec<SessionSearchMatch> = hits
            .into_iter()
            .take(spec.limit)
            .map(|entry| {
                let excerpt = build_excerpt(
                    &entry.doc.text,
                    &compiled.terms,
                    self.config.snippet_chars,
                    &self.folder,
                );
                SessionSearchMatch {
                    field: entry.doc.field,
                    seq: entry.doc.seq,
                    time: entry.doc.time,
                    snippet: excerpt.snippet,
                    highlights: excerpt.highlights,
                }
            })
            .collect();

        Ok(SessionSearchWithinResult {
            session_id: spec.session_id,
            cwd: session.meta.cwd.clone(),
            items,
            has_more,
            complete: true,
        })
    }

    /// Explicitly consume and close the index, releasing all stored sessions and documents
    /// (`AGENTS.md` §4 Invariant #4, `index.ts:381-387`).
    ///
    /// Returns a [`ClosedSessionSearchIndex`] whose queries fail deterministically with
    /// [`SessionSearchErrorCode::SessionSearchClosed`] and whose `capabilities().enabled` is
    /// `false`.
    pub fn close(mut self) -> ClosedSessionSearchIndex {
        self.sessions.clear();
        self.docs.clear();
        self.session_docs.clear();
        ClosedSessionSearchIndex {
            indexed_fields: self.config.indexed_fields,
            max_limit: self.config.max_limit,
        }
    }
}

/// Typestate handle produced by [`InMemorySessionSearchIndex::close`].
///
/// Reports `capabilities().enabled == false` and rejects all queries/mutations with
/// [`SessionSearchErrorCode::SessionSearchClosed`] (`index.ts:302-308,381-387,535-537`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosedSessionSearchIndex {
    indexed_fields: Vec<SessionSearchField>,
    max_limit: usize,
}

impl ClosedSessionSearchIndex {
    /// Report capabilities of a closed index (`enabled == false`) (`index.ts:302-308`).
    pub fn capabilities(&self) -> SessionSearchCapabilities {
        SessionSearchCapabilities {
            enabled: false,
            indexed_fields: self.indexed_fields.clone(),
            max_limit: self.max_limit,
        }
    }

    /// Always returns `SESSION_SEARCH_CLOSED`.
    pub fn search(
        &self,
        _query: &SessionSearchQuery,
        _options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchResult, SessionSearchError> {
        Err(SessionSearchError::closed(
            "harness-session-search::index::ClosedSessionSearchIndex::search (upstream: index.ts:535-537)",
        ))
    }

    /// Always returns `SESSION_SEARCH_CLOSED`.
    pub fn stream(
        &self,
        _query: &SessionSearchQuery,
        _options: Option<&SessionSearchOptions>,
    ) -> Result<Vec<SessionSearchStreamFrame>, SessionSearchError> {
        Err(SessionSearchError::closed(
            "harness-session-search::index::ClosedSessionSearchIndex::stream (upstream: index.ts:535-537)",
        ))
    }

    /// Always returns `SESSION_SEARCH_CLOSED`.
    pub fn search_session(
        &self,
        _query: &SessionSearchWithinQuery,
        _options: Option<&SessionSearchOptions>,
    ) -> Result<SessionSearchWithinResult, SessionSearchError> {
        Err(SessionSearchError::closed(
            "harness-session-search::index::ClosedSessionSearchIndex::search_session (upstream: index.ts:535-537)",
        ))
    }

    /// Always returns `SESSION_SEARCH_CLOSED`.
    pub fn upsert_session(&mut self, _meta: SessionMetadata) -> Result<(), SessionSearchError> {
        Err(SessionSearchError::closed(
            "harness-session-search::index::ClosedSessionSearchIndex::upsert_session",
        ))
    }

    /// Always returns `SESSION_SEARCH_CLOSED`.
    pub fn add_document(
        &mut self,
        _input: IndexedDocumentInput,
    ) -> Result<Option<u64>, SessionSearchError> {
        Err(SessionSearchError::closed(
            "harness-session-search::index::ClosedSessionSearchIndex::add_document",
        ))
    }
}
