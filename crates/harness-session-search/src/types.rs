//! Browser- and Host-safe seam types for the standalone session full-text search contract.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/types.ts:1-235`
//!     (`SessionSearchField`, `SessionSearchNumberRange`, `SessionSearchScope`,
//!     `SessionSearchHighlightSpan`, `SessionSearchMatch`, `SessionSearchSessionHit`,
//!     `SessionSearchQuery`, `SessionSearchWithinQuery`, `SessionSearchStreamFrame`,
//!     `SessionSearchResult`, `SessionSearchWithinResult`, `SessionSearchOptions`,
//!     `SessionSearchCapabilities`)
//!   - `upstream/dsh/packages/session-search/session-search/src/index.ts:30-42`
//!     (`SESSION_SEARCH_FIELDS` canonical display order)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/writer.ts:21-46`
//!     (`fieldCode`, `fieldOfCode`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making illegal states unrepresentable)

use std::fmt;

use harness_types::SessionId;

use crate::error::{SessionSearchError, SessionSearchErrorCode};

/// Searchable semantic field kinds across session titles and events; `Prompt` is text the user sent
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:9-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionSearchField {
    /// Session title (`"title"`, stored code `0`).
    Title,
    /// User-authored prompt text (`"prompt"`, stored code `1`).
    Prompt,
    /// Assistant response text (`"response"`, stored code `2`).
    Response,
    /// Assistant reasoning / thinking text (`"thinking"`, stored code `3`).
    Thinking,
    /// Tool call name and arguments (`"tool-call"`, stored code `4`).
    ToolCall,
    /// Tool result text and error summaries (`"tool-result"`, stored code `5`).
    ToolResult,
}

/// Every semantic field known to the session-search contract, in canonical display order
/// (`upstream/dsh/packages/session-search/session-search/src/index.ts:30-42`).
pub const SESSION_SEARCH_FIELDS: [SessionSearchField; 6] = [
    SessionSearchField::Title,
    SessionSearchField::Prompt,
    SessionSearchField::Response,
    SessionSearchField::Thinking,
    SessionSearchField::ToolCall,
    SessionSearchField::ToolResult,
];

impl SessionSearchField {
    /// Canonical wire string representation (`types.ts:9-16`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Prompt => "prompt",
            Self::Response => "response",
            Self::Thinking => "thinking",
            Self::ToolCall => "tool-call",
            Self::ToolResult => "tool-result",
        }
    }

    /// Parse a wire field name (`types.ts:9-16`).
    pub fn parse(raw: &str) -> Result<Self, SessionSearchError> {
        match raw {
            "title" => Ok(Self::Title),
            "prompt" => Ok(Self::Prompt),
            "response" => Ok(Self::Response),
            "thinking" => Ok(Self::Thinking),
            "tool-call" => Ok(Self::ToolCall),
            "tool-result" => Ok(Self::ToolResult),
            _ => Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidFilter,
                "unknown session search field",
                "one of title, prompt, response, thinking, tool-call, tool-result",
                "unrecognized field name",
                "harness-session-search::types::SessionSearchField::parse (upstream: types.ts:9-16)",
                "pass one of the 6 canonical SessionSearchField names",
            )),
        }
    }

    /// Stored numeric code matching upstream `docs.field` (`writer.ts:21-33`).
    pub const fn code(self) -> u8 {
        match self {
            Self::Title => 0,
            Self::Prompt => 1,
            Self::Response => 2,
            Self::Thinking => 3,
            Self::ToolCall => 4,
            Self::ToolResult => 5,
        }
    }

    /// Convert a stored numeric code back to `SessionSearchField` (`writer.ts:43-47`).
    pub fn from_code(code: u8) -> Result<Self, SessionSearchError> {
        match code {
            0 => Ok(Self::Title),
            1 => Ok(Self::Prompt),
            2 => Ok(Self::Response),
            3 => Ok(Self::Thinking),
            4 => Ok(Self::ToolCall),
            5 => Ok(Self::ToolResult),
            _ => Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchIndexFailed,
                format!("unknown field code {code} in the session search index"),
                "field code in 0..=5",
                format!("field code {code}"),
                "harness-session-search::types::SessionSearchField::from_code (upstream: writer.ts:43-47)",
                "rebuild or repair the session search index",
            )),
        }
    }
}

impl fmt::Display for SessionSearchField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inclusive range over non-negative integers such as Unix epoch milliseconds or event sequence
/// numbers (`upstream/dsh/packages/session-search/session-search/src/types.ts:41-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionSearchNumberRange {
    /// Inclusive lower bound; `None` means unbounded below.
    pub from: Option<u64>,
    /// Inclusive upper bound; `None` means unbounded above.
    pub to: Option<u64>,
}

impl SessionSearchNumberRange {
    /// Construct a range from optional inclusive bounds.
    pub const fn new(from: Option<u64>, to: Option<u64>) -> Self {
        Self { from, to }
    }

    /// Returns `true` when both bounds are present and `from > to`.
    pub const fn is_inverted(self) -> bool {
        match (self.from, self.to) {
            (Some(from), Some(to)) => from > to,
            _ => false,
        }
    }

    /// Returns `true` when `value` satisfies the inclusive bounds.
    pub const fn contains(self, value: u64) -> bool {
        if let Some(from) = self.from {
            if value < from {
                return false;
            }
        }
        if let Some(to) = self.to {
            if value > to {
                return false;
            }
        }
        true
    }
}

/// Cross-session search scope: all sessions, or sessions under selected workspaces
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:48-54`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SessionSearchScope {
    /// Search across all sessions.
    #[default]
    Global,
    /// Match canonical absolute workspace directory paths against session `cwd`; an empty list
    /// matches no session.
    Workspace {
        /// Canonical absolute workspace directory paths.
        paths: Vec<String>,
    },
}

/// Half-open UTF-16 code-unit highlight interval `[start, end)` within a snippet
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:56-61`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionSearchHighlightSpan {
    /// Inclusive UTF-16 code-unit start offset (`0 <= start < end <= snippet_utf16_len`).
    pub start: usize,
    /// Exclusive UTF-16 code-unit end offset.
    pub end: usize,
}

/// Highlighted excerpt from one matched field in a session title or event
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:63-74`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchMatch {
    /// Semantic field that produced this excerpt.
    pub field: SessionSearchField,
    /// Event sequence in the session log, or `None` when matched from metadata without an event seq.
    pub seq: Option<u64>,
    /// Event or title timestamp in Unix epoch milliseconds.
    pub time: u64,
    /// Bounded plain-text excerpt containing the matched terms.
    pub snippet: String,
    /// Non-overlapping, ascending UTF-16 code-unit intervals within `snippet` that matched the query.
    pub highlights: Vec<SessionSearchHighlightSpan>,
}

/// Ranked session hit carrying metadata and one representative match
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:76-90`).
///
/// Note: upstream names the representative match field `match`; Rust reserves `match`, so this
/// struct names it `matched`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchSessionHit {
    /// Matched session identity.
    pub session_id: SessionId,
    /// Latest known session title when available.
    pub title: Option<String>,
    /// Canonical working directory recorded on the session header when present.
    pub cwd: Option<String>,
    /// Session creation timestamp in Unix epoch milliseconds.
    pub created_at: u64,
    /// Direct parent session identity when present on the session header.
    pub parent_session: Option<SessionId>,
    /// Highlighted match chosen when the session is emitted (upstream field name: `match`).
    pub matched: SessionSearchMatch,
}

/// Cross-session or workspace-scoped search request
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:92-129`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SessionSearchQuery {
    /// Caller search text; surrounding whitespace is ignored and empty queries are rejected.
    pub query: String,
    /// Global or workspace scope; defaults to `SessionSearchScope::Global`.
    pub scope: Option<SessionSearchScope>,
    /// Keep only sessions whose header records a working directory (`cwd.is_some()`).
    pub require_cwd: bool,
    /// Semantic fields to search; `None` uses provider defaults, `Some(vec![])` is rejected.
    pub fields: Option<Vec<SessionSearchField>>,
    /// Allowlist of session IDs; `Some(vec![])` matches no session.
    pub include_session_ids: Option<Vec<SessionId>>,
    /// Denylist of session IDs; `Some(vec![])` excludes none.
    pub exclude_session_ids: Option<Vec<SessionId>>,
    /// Restrict session `origin` values (`None` element matches top-level sessions with no origin);
    /// `Some(vec![])` matches no session.
    pub origins: Option<Vec<Option<String>>>,
    /// Restrict parent session identities (`None` element matches root sessions);
    /// `Some(vec![])` matches no session.
    pub parent_sessions: Option<Vec<Option<SessionId>>>,
    /// Inclusive session `created_at` filter in Unix epoch milliseconds.
    pub created_at: Option<SessionSearchNumberRange>,
    /// Inclusive matched-event timestamp filter in Unix epoch milliseconds.
    pub event_time: Option<SessionSearchNumberRange>,
    /// Inclusive matched-event sequence filter.
    pub event_seq: Option<SessionSearchNumberRange>,
    /// Maximum ranked session hits to emit; defaults to provider's `default_limit`.
    pub limit: Option<usize>,
}

impl SessionSearchQuery {
    /// Construct a minimal cross-session search query with default filters.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            ..Self::default()
        }
    }
}

impl fmt::Debug for SessionSearchQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSearchQuery")
            .field("query_bytes", &self.query.len())
            .field("scope", &self.scope)
            .field("require_cwd", &self.require_cwd)
            .field("fields", &self.fields)
            .field(
                "include_session_ids_len",
                &self.include_session_ids.as_ref().map(Vec::len),
            )
            .field(
                "exclude_session_ids_len",
                &self.exclude_session_ids.as_ref().map(Vec::len),
            )
            .field("origins_len", &self.origins.as_ref().map(Vec::len))
            .field(
                "parent_sessions_len",
                &self.parent_sessions.as_ref().map(Vec::len),
            )
            .field("created_at", &self.created_at)
            .field("event_time", &self.event_time)
            .field("event_seq", &self.event_seq)
            .field("limit", &self.limit)
            .finish()
    }
}

/// Single-session search request returning ranked field matches within one session
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:131-150`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSearchWithinQuery {
    /// Target session to search within.
    pub session_id: SessionId,
    /// Caller search text; surrounding whitespace is ignored and empty queries are rejected.
    pub query: String,
    /// Semantic fields to search; `None` uses provider defaults, `Some(vec![])` is rejected.
    pub fields: Option<Vec<SessionSearchField>>,
    /// Inclusive matched-event sequence filter.
    pub seq: Option<SessionSearchNumberRange>,
    /// Inclusive matched-event timestamp filter in Unix epoch milliseconds.
    pub time: Option<SessionSearchNumberRange>,
    /// Maximum ranked matches to return; defaults to provider's `default_limit`.
    pub limit: Option<usize>,
}

impl SessionSearchWithinQuery {
    /// Construct a minimal single-session search query with default filters.
    pub fn new(session_id: SessionId, query: impl Into<String>) -> Self {
        Self {
            session_id,
            query: query.into(),
            fields: None,
            seq: None,
            time: None,
            limit: None,
        }
    }
}

impl fmt::Debug for SessionSearchWithinQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionSearchWithinQuery")
            .field("session_id", &self.session_id)
            .field("query_bytes", &self.query.len())
            .field("fields", &self.fields)
            .field("seq", &self.seq)
            .field("time", &self.time)
            .field("limit", &self.limit)
            .finish()
    }
}

/// Incomplete-coverage state reported on a `Done` stream frame (`types.ts:174-179`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionSearchProgressState {
    /// Index build is still in progress; retrying later may improve coverage.
    Indexing,
    /// Index build settled with partial coverage.
    Settled,
    /// Index build failed.
    Failed,
}

impl SessionSearchProgressState {
    /// Upstream wire string representation (`types.ts:176`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Indexing => "indexing",
            Self::Settled => "settled",
            Self::Failed => "failed",
        }
    }
}

/// Whole-store indexing counts reported when known (`types.ts:177`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSearchProgressCounts {
    /// Number of indexed sessions.
    pub indexed: u64,
    /// Total sessions known in the store.
    pub total: u64,
}

/// Progress indicator emitted when `complete == false` (`types.ts:175-178`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionSearchProgress {
    /// Indexing progress state.
    pub state: SessionSearchProgressState,
    /// Optional indexed/total counts.
    pub counts: Option<SessionSearchProgressCounts>,
}

/// Incremental frame emitted by a streaming cross-session search
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:152-180`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionSearchStreamFrame {
    /// Newly found session hits, best first within the batch.
    Matches {
        /// Ranked batch of hits.
        items: Vec<SessionSearchSessionHit>,
    },
    /// Terminal frame indicating completion and whether more sessions matched beyond `limit`.
    Done {
        /// Whether matching sessions existed beyond the requested `limit`.
        has_more: bool,
        /// Whether the index held the complete stored history when answering.
        complete: bool,
        /// Optional progress when `complete` is `false`.
        progress: Option<SessionSearchProgress>,
    },
}

/// Complete collected result of a cross-session search
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:182-190`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchResult {
    /// Session hits in batch/rank order, bounded by `limit`.
    pub items: Vec<SessionSearchSessionHit>,
    /// Whether additional matching sessions existed beyond `items.len()`.
    pub has_more: bool,
    /// Whether the index held the complete stored history when answering.
    pub complete: bool,
}

/// Complete collected result of a single-session search
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:192-204`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchWithinResult {
    /// Target session identity.
    pub session_id: SessionId,
    /// Canonical working directory recorded on the session header when present.
    pub cwd: Option<String>,
    /// Ranked event or title matches within the session, bounded by `limit`.
    pub items: Vec<SessionSearchMatch>,
    /// Whether additional matches existed beyond `items.len()`.
    pub has_more: bool,
    /// Whether the session's complete stored history was searchable.
    pub complete: bool,
}

/// Per-call execution options for search operations
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:206-221`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionSearchOptions {
    /// Cooperative synchronous cancellation flag (replaces JS `AbortSignal`).
    pub aborted: bool,
    /// Prefer a matching non-title excerpt for each cross-session hit without changing its rank.
    pub prefer_content_excerpt: bool,
    /// Marks a later page or retry of the same search.
    pub continuation: bool,
}

/// Static capabilities and current availability of a session search provider
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:223-231`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchCapabilities {
    /// Whether the backend is currently enabled and open.
    pub enabled: bool,
    /// Semantic fields currently indexed and searchable.
    pub indexed_fields: Vec<SessionSearchField>,
    /// Maximum accepted `limit` per query.
    pub max_limit: usize,
}
