//! `harness-session-query` — Pure-`std` DeepSeek session-query, session-query-sqlite
//! query/schema, tool-session-list pagination/sorting, and session-log-export
//! markdown/routes pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query/src/config.ts:6-57`
//!     (`SESSION_QUERY_READ_WINDOW_MAX`, `SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY`,
//!     `SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE`, `SessionQueryErrorCode` 17 variants,
//!     `SessionQueryError`)
//!   - `upstream/dsh/packages/session-query/session-query/src/types.ts:30-50,205-245`
//!     (`SessionListMetadata`, `SessionEventSurface`, `SessionFormatStatus`,
//!     `SessionAvailability`, `SessionResultRange`, `SessionResultFilter`,
//!     `SessionEventResultFilter`, `SessionEventMetadataFilter`, `SessionRecord`,
//!     `SessionEventRecord`, `SessionEventSearchDocument`)
//!   - `upstream/dsh/packages/session-query/session-query/src/cursor.ts:5-15`
//!     (`SessionSearchCursor` branded opaque continuation token)
//!   - `upstream/dsh/packages/session-query/session-query/src/filters.ts:17-243`
//!     (`filterSessionResults`, `filterSessionEventDocuments`,
//!     `materializeSessionResultFilters`, `materializeSessionEventResultFilters`,
//!     `compileSessionTextFilter`, finite range validation `from <= to`)
//!   - `upstream/dsh/packages/session-query/session-query/src/extraction.ts:15-87`
//!     (`extractSessionEventText`, `turnEndText`, `contentText`, `blockText`, `joinText`)
//!   - `upstream/dsh/packages/session-query/session-query/src/documents.ts:15-75`
//!     (`buildSessionEventRecords`, `buildSessionEventSearchDocuments`, surface classification)
//!   - `upstream/dsh/packages/session-query/session-query/src/list-metadata.ts:14-35`
//!     (`sessionListMetadata` stateVersion=1 fold: `blank`, `lastPromptAt`)
//!   - `upstream/dsh/packages/session-query/session-query/src/sources.ts:11-25`
//!     (`assertSessionHeadersCompatible`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/query.ts:19-477`
//!     (`FTS_HIGHLIGHT_START`, `FTS_HIGHLIGHT_END`, `SQLITE_MAX_PAGE_LIMIT`,
//!     `SQLITE_PORTABLE_VARIABLE_LIMIT`, `SQLITE_FTS5_OUTER_PREDICATE_LIMIT`,
//!     `assertPortableBindingCount`, `assertFts5OuterPredicateCount`, `normalizeQuery`,
//!     `normalizeLimit`, `normalizeSessionRequest`, `normalizeEventRequest`,
//!     `buildSessionWhere`, `buildEventWhere`, `quoteFtsData`, `sanitizeFtsText`,
//!     `requestFingerprint`, `makeSnippet`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/schema.ts:8-173`
//!     (`SESSION_QUERY_SQLITE_SCHEMA_VERSION`, `SESSION_QUERY_SQLITE_APPLICATION_ID`,
//!     `JournalMode`, `DERIVED_USER_TABLES`, open/reset/foreign validation decision,
//!     `quoteIdentifier`)
//!   - `upstream/dsh/packages/session-query/tool-session-list/src/list.ts:36-123`
//!     (`DEFAULT_PAGE_LIMIT`, `MAX_PAGE_LIMIT`, `resolvePage`, `listSessions` sort & slice)
//!   - `upstream/dsh/packages/session-query/session-log-export/src/routes.ts:7-17`
//!     (`SESSION_LOG_EXPORT_PATH`, `SESSION_LOG_EXPORT_ROUTE`,
//!     `SESSION_MARKDOWN_EXPORT_PATH`, `SESSION_MARKDOWN_EXPORT_ROUTE`)
//!   - `upstream/dsh/packages/session-query/session-log-export/src/markdown.ts:21-367`
//!     (`UNTITLED_SESSION_MARKDOWN_TITLE`, `formatSessionMarkdown`, `normalizedTitle`,
//!     `quote`, `fenced`, `trimBlankEdgeLines`, `closeUnfinishedFence`,
//!     `escapeWrapperTags`, `escapeWrapperTagsOutsideFences`, `labelName`,
//!     `imageLabel`, `fileLabel`, `jsonArguments`)
//!   - `upstream/dsh/packages/core/session/src/types.ts:95-155`
//!     (`SessionHeader`, `SessionOrigin`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero direct
//!     FS/Net/Process/Env/Clock/SQLite IO; events, surface sets, table lists, and paths
//!     are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums with `as_str`/`FromStr`
//!     roundtrip for all vocabularies)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth caps, checked
//!     arithmetic, UTF-8 safe codepoint slicing, zero panics on public APIs, structured
//!     errors convertible to five-field [`HarnessError`] per `AGENTS.md` §6)
//!   - Redacted `Debug`: cursors, working directory paths, extracted/markdown text,
//!     tool arguments, titles, SQL string bindings, and query strings report byte
//!     lengths or counts only.
//! - **Known differences** (`docs/tasks/M2-batch31.yaml`):
//!   - Corpus observation, tracing, sqlite FTS5 execution, archive/zip export, and
//!     Cordis service/tool registration are deferred to the host wiring batch.
//!   - Session events, headers, and folded surface sets (`current`/`shadowed`) are
//!     represented via injected pure Rust structs/enums (`SessionEventInput`,
//!     `SessionHeader`, `SurfaceClassification`) rather than runtime Cordis/session-store
//!     instances.
//!   - `compile_session_text_filter` implements exact literal case-insensitive,
//!     whitespace-flexible token matching in pure `std` without a `regex` crate
//!     dependency (avoiding regex compilation overhead and backtracking).
//!   - `request_fingerprint` sorts canonical filter values and clauses using deterministic
//!     Unicode code-point order (`Ord` on `&str`) rather than JS locale-dependent
//!     `String.prototype.localeCompare`.
//!   - `SessionSearchCursor::new` enforces non-empty and bounded length at runtime
//!     (DSH `Branded<'SessionSearchCursor'>` is compile-time-only).

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;

use harness_caps::Cap;
use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, ErrorCode, HarnessError,
    JsonLimits, JsonValue, SessionId,
};

// ---------------------------------------------------------------------------
// Constants & Bar v2 limits
// ---------------------------------------------------------------------------

/// Default maximum `before`/`after` raw-event window (`config.ts:6`).
pub const SESSION_QUERY_READ_WINDOW_MAX: usize = 50;

/// Default maximum number of concurrent persisted-log reads (`config.ts:9`).
pub const SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY: usize = 4;

/// Default maximum number of cold prepared-Session observations cached (`config.ts:12`).
pub const SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE: usize = 5;

/// Persistence projection key for session-list metadata (`list-metadata.ts:28`).
pub const SESSION_LIST_METADATA_KEY: &str = "sessionListMetadata";

/// Persistence state version for session-list metadata (`list-metadata.ts:33`).
pub const SESSION_LIST_METADATA_STATE_VERSION: u32 = 1;

/// Collision-free marker inserted before an FTS5 match by `highlight()` (`query.ts:19`).
pub const FTS_HIGHLIGHT_START: &str = "\u{FDD0}";

/// Collision-free marker inserted after an FTS5 match by `highlight()` (`query.ts:21`).
pub const FTS_HIGHLIGHT_END: &str = "\u{FDD1}";

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
pub const MAX_SAFE_INTEGER_I64: i64 = (1i64 << 53) - 1;

/// Largest page size whose internal lookahead remains an exact SQLite integer binding (`query.ts:24`).
pub const SQLITE_MAX_PAGE_LIMIT: i64 = MAX_SAFE_INTEGER_I64 - 1;

/// Portable host-parameter ceiling shared by predicate and statement builders (`query.ts:27`).
pub const SQLITE_PORTABLE_VARIABLE_LIMIT: usize = 32_766;

/// Supported outer-predicate budget that keeps SQLite FTS5 MATCH usable (`query.ts:30`).
pub const SQLITE_FTS5_OUTER_PREDICATE_LIMIT: usize = 14;

/// Current derived-index schema version (`schema.ts:8`).
pub const SESSION_QUERY_SQLITE_SCHEMA_VERSION: u32 = 8;

/// SQLite application id protecting unrelated databases from derived resets (`schema.ts:11`).
pub const SESSION_QUERY_SQLITE_APPLICATION_ID: u32 = 0x4453_4851;

/// Recognized derived SQLite user tables (`schema.ts:16-25`).
pub const DERIVED_USER_TABLES: [&str; 8] = [
    "search_state",
    "persisted_sessions",
    "persisted_docs",
    "persisted_docs_data",
    "persisted_docs_idx",
    "persisted_docs_content",
    "persisted_docs_docsize",
    "persisted_docs_config",
];

/// Default page limit for `tool-session-list` (`list.ts:39`).
pub const DEFAULT_PAGE_LIMIT: usize = 20;

/// Maximum page limit for `tool-session-list` (`list.ts:41`).
pub const MAX_PAGE_LIMIT: usize = 100;

/// Absolute registration path for the ZIP download route (`routes.ts:8`).
pub const SESSION_LOG_EXPORT_PATH: &str = "/api/session.export";

/// Browser-relative form of [`SESSION_LOG_EXPORT_PATH`] (`routes.ts:11`).
pub const SESSION_LOG_EXPORT_ROUTE: &str = "api/session.export";

/// Absolute registration path for the Markdown copy route (`routes.ts:14`).
pub const SESSION_MARKDOWN_EXPORT_PATH: &str = "/api/session.markdown";

/// Browser-relative form of [`SESSION_MARKDOWN_EXPORT_PATH`] (`routes.ts:17`).
pub const SESSION_MARKDOWN_EXPORT_ROUTE: &str = "api/session.markdown";

/// Heading used when the log carries no title (`markdown.ts:21`).
pub const UNTITLED_SESSION_MARKDOWN_TITLE: &str = "Untitled Session";

// Bar v2 DoS caps
/// Bar v2 cap on UTF-8 bytes accepted in a [`SessionSearchCursor`].
pub const MAX_CURSOR_BYTES: usize = 8_192;
/// Bar v2 cap on filter clauses accepted in a single filter list.
pub const MAX_FILTERS: usize = 64;
/// Bar v2 cap on total values across filter clauses in pure filtering.
pub const MAX_FILTER_VALUES: usize = SQLITE_PORTABLE_VARIABLE_LIMIT;
/// Bar v2 cap on UTF-8 bytes accepted in a search query or text filter.
pub const MAX_QUERY_BYTES: usize = 16_384;
/// Bar v2 cap on whitespace-separated tokens in a compiled text filter.
pub const MAX_TEXT_FILTER_TOKENS: usize = 256;
/// Bar v2 cap on records/documents/events processed in a single batch call.
pub const MAX_ITEMS_PER_CALL: usize = 65_536;
/// Bar v2 cap on content blocks or todo items in a single event.
pub const MAX_BLOCKS_PER_EVENT: usize = 4_096;
/// Bar v2 cap on UTF-8 bytes emitted by text extraction or snippet/fingerprint helpers.
pub const MAX_TEXT_BYTES: usize = 1_048_576;
/// Bar v2 cap on UTF-8 bytes emitted by [`format_session_markdown`].
pub const MAX_MARKDOWN_BYTES: usize = 4_194_304;
/// Bar v2 cap on UTF-8 bytes accepted in a SQLite identifier or user table list entry.
pub const MAX_IDENTIFIER_BYTES: usize = 512;
/// Bar v2 cap on SQLite user table entries inspected on open.
pub const MAX_USER_TABLES: usize = 256;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

fn is_js_whitespace(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

// ---------------------------------------------------------------------------
// Error taxonomy & structured error (`config.ts:29-57`)
// ---------------------------------------------------------------------------

/// Stable machine-routable failure taxonomy for session reads, traces, and search
/// (`config.ts:29-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionQueryErrorCode {
    /// `'SESSION_QUERY_ABORTED'`
    SessionQueryAborted,
    /// `'SESSION_QUERY_CORRUPT_SESSION'`
    SessionQueryCorruptSession,
    /// `'SESSION_QUERY_EVENT_NOT_FOUND'`
    SessionQueryEventNotFound,
    /// `'SESSION_QUERY_INDEX_FAILED'`
    SessionQueryIndexFailed,
    /// `'SESSION_QUERY_INVALID_CONFIG'`
    SessionQueryInvalidConfig,
    /// `'SESSION_QUERY_INVALID_CURSOR'`
    SessionQueryInvalidCursor,
    /// `'SESSION_QUERY_INVALID_FILTER'`
    SessionQueryInvalidFilter,
    /// `'SESSION_QUERY_INVALID_LIMIT'`
    SessionQueryInvalidLimit,
    /// `'SESSION_QUERY_INVALID_QUERY'`
    SessionQueryInvalidQuery,
    /// `'SESSION_QUERY_INVALID_LINEAGE'`
    SessionQueryInvalidLineage,
    /// `'SESSION_QUERY_INVALID_SURFACE'`
    SessionQueryInvalidSurface,
    /// `'SESSION_QUERY_INVALID_WINDOW'`
    SessionQueryInvalidWindow,
    /// `'SESSION_QUERY_PERSISTENCE_FAILED'`
    SessionQueryPersistenceFailed,
    /// `'SESSION_QUERY_SEARCH_DISABLED'`
    SessionQuerySearchDisabled,
    /// `'SESSION_QUERY_SESSION_NOT_FOUND'`
    SessionQuerySessionNotFound,
    /// `'SESSION_QUERY_STALE_CURSOR'`
    SessionQueryStaleCursor,
    /// `'SESSION_QUERY_SOURCE_CONFLICT'`
    SessionQuerySourceConflict,
}

impl SessionQueryErrorCode {
    /// All 17 error codes in upstream declaration order (`config.ts:29-46`).
    pub const ALL: [Self; 17] = [
        Self::SessionQueryAborted,
        Self::SessionQueryCorruptSession,
        Self::SessionQueryEventNotFound,
        Self::SessionQueryIndexFailed,
        Self::SessionQueryInvalidConfig,
        Self::SessionQueryInvalidCursor,
        Self::SessionQueryInvalidFilter,
        Self::SessionQueryInvalidLimit,
        Self::SessionQueryInvalidQuery,
        Self::SessionQueryInvalidLineage,
        Self::SessionQueryInvalidSurface,
        Self::SessionQueryInvalidWindow,
        Self::SessionQueryPersistenceFailed,
        Self::SessionQuerySearchDisabled,
        Self::SessionQuerySessionNotFound,
        Self::SessionQueryStaleCursor,
        Self::SessionQuerySourceConflict,
    ];

    /// Stable wire string (`config.ts:29-46`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionQueryAborted => "SESSION_QUERY_ABORTED",
            Self::SessionQueryCorruptSession => "SESSION_QUERY_CORRUPT_SESSION",
            Self::SessionQueryEventNotFound => "SESSION_QUERY_EVENT_NOT_FOUND",
            Self::SessionQueryIndexFailed => "SESSION_QUERY_INDEX_FAILED",
            Self::SessionQueryInvalidConfig => "SESSION_QUERY_INVALID_CONFIG",
            Self::SessionQueryInvalidCursor => "SESSION_QUERY_INVALID_CURSOR",
            Self::SessionQueryInvalidFilter => "SESSION_QUERY_INVALID_FILTER",
            Self::SessionQueryInvalidLimit => "SESSION_QUERY_INVALID_LIMIT",
            Self::SessionQueryInvalidQuery => "SESSION_QUERY_INVALID_QUERY",
            Self::SessionQueryInvalidLineage => "SESSION_QUERY_INVALID_LINEAGE",
            Self::SessionQueryInvalidSurface => "SESSION_QUERY_INVALID_SURFACE",
            Self::SessionQueryInvalidWindow => "SESSION_QUERY_INVALID_WINDOW",
            Self::SessionQueryPersistenceFailed => "SESSION_QUERY_PERSISTENCE_FAILED",
            Self::SessionQuerySearchDisabled => "SESSION_QUERY_SEARCH_DISABLED",
            Self::SessionQuerySessionNotFound => "SESSION_QUERY_SESSION_NOT_FOUND",
            Self::SessionQueryStaleCursor => "SESSION_QUERY_STALE_CURSOR",
            Self::SessionQuerySourceConflict => "SESSION_QUERY_SOURCE_CONFLICT",
        }
    }

    /// Parse one wire error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SESSION_QUERY_ABORTED" => Some(Self::SessionQueryAborted),
            "SESSION_QUERY_CORRUPT_SESSION" => Some(Self::SessionQueryCorruptSession),
            "SESSION_QUERY_EVENT_NOT_FOUND" => Some(Self::SessionQueryEventNotFound),
            "SESSION_QUERY_INDEX_FAILED" => Some(Self::SessionQueryIndexFailed),
            "SESSION_QUERY_INVALID_CONFIG" => Some(Self::SessionQueryInvalidConfig),
            "SESSION_QUERY_INVALID_CURSOR" => Some(Self::SessionQueryInvalidCursor),
            "SESSION_QUERY_INVALID_FILTER" => Some(Self::SessionQueryInvalidFilter),
            "SESSION_QUERY_INVALID_LIMIT" => Some(Self::SessionQueryInvalidLimit),
            "SESSION_QUERY_INVALID_QUERY" => Some(Self::SessionQueryInvalidQuery),
            "SESSION_QUERY_INVALID_LINEAGE" => Some(Self::SessionQueryInvalidLineage),
            "SESSION_QUERY_INVALID_SURFACE" => Some(Self::SessionQueryInvalidSurface),
            "SESSION_QUERY_INVALID_WINDOW" => Some(Self::SessionQueryInvalidWindow),
            "SESSION_QUERY_PERSISTENCE_FAILED" => Some(Self::SessionQueryPersistenceFailed),
            "SESSION_QUERY_SEARCH_DISABLED" => Some(Self::SessionQuerySearchDisabled),
            "SESSION_QUERY_SESSION_NOT_FOUND" => Some(Self::SessionQuerySessionNotFound),
            "SESSION_QUERY_STALE_CURSOR" => Some(Self::SessionQueryStaleCursor),
            "SESSION_QUERY_SOURCE_CONFLICT" => Some(Self::SessionQuerySourceConflict),
            _ => None,
        }
    }
}

impl fmt::Display for SessionQueryErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionQueryErrorCode {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of the 17 SessionQueryErrorCode values",
                format!("raw_len={}", s.len()),
                "harness-session-query::SessionQueryErrorCode::from_str (config.ts:29-46)",
                "supply a valid SESSION_QUERY_* error code",
            )
        })
    }
}

/// Typed session-query failure (`config.ts:49-56`).
///
/// `Debug` redacts `message` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionQueryError {
    /// Closed failure code.
    pub code: SessionQueryErrorCode,
    /// Non-secret diagnostic summary.
    pub message: String,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl SessionQueryError {
    /// Construct a structured [`SessionQueryError`].
    pub fn new(
        code: SessionQueryErrorCode,
        message: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            location,
            fix_hint,
        }
    }

    /// Convert to workspace five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let code = match self.code {
            SessionQueryErrorCode::SessionQueryEventNotFound
            | SessionQueryErrorCode::SessionQuerySessionNotFound => ErrorCode::NotFound,
            SessionQueryErrorCode::SessionQueryCorruptSession
            | SessionQueryErrorCode::SessionQueryInvalidSurface
            | SessionQueryErrorCode::SessionQueryInvalidLineage => ErrorCode::CorruptLog,
            SessionQueryErrorCode::SessionQueryAborted
            | SessionQueryErrorCode::SessionQuerySearchDisabled
            | SessionQueryErrorCode::SessionQueryStaleCursor
            | SessionQueryErrorCode::SessionQuerySourceConflict => ErrorCode::InvalidState,
            SessionQueryErrorCode::SessionQueryIndexFailed
            | SessionQueryErrorCode::SessionQueryPersistenceFailed => ErrorCode::IoError,
            SessionQueryErrorCode::SessionQueryInvalidConfig
            | SessionQueryErrorCode::SessionQueryInvalidCursor
            | SessionQueryErrorCode::SessionQueryInvalidFilter
            | SessionQueryErrorCode::SessionQueryInvalidLimit
            | SessionQueryErrorCode::SessionQueryInvalidQuery
            | SessionQueryErrorCode::SessionQueryInvalidWindow => ErrorCode::InvalidInput,
        };
        HarnessError::new(
            code,
            "valid session-query operation",
            format!("session_query_error={}", self.code.as_str()),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for SessionQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionQueryError")
            .field("code", &self.code)
            .field("message_len", &self.message.len())
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for SessionQueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: {} (hint: {})",
            self.code, self.location, self.message, self.fix_hint
        )
    }
}

impl std::error::Error for SessionQueryError {}

impl From<SessionQueryError> for HarnessError {
    fn from(value: SessionQueryError) -> Self {
        value.into_harness_error()
    }
}

/// Backend-independent configuration inherited by every session-query implementation
/// (`config.ts:15-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionQueryConfig {
    /// Maximum accepted raw read context on either side (defaults to 50).
    pub read_window_max: Option<usize>,
    /// Maximum concurrent persisted-log reads in one batch read (defaults to 4).
    pub persisted_read_concurrency: Option<usize>,
    /// Maximum cold prepared-Session observations retained for reuse (defaults to 5).
    pub prepared_session_cache_size: Option<usize>,
}

// ---------------------------------------------------------------------------
// Core vocabularies & branded cursor (`types.ts`, `cursor.ts`)
// ---------------------------------------------------------------------------

/// Event placement in the folded session surface (`types.ts:37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionEventSurface {
    /// `'current'`
    Current,
    /// `'shadowed'`
    Shadowed,
    /// `'log-only'`
    LogOnly,
}

impl SessionEventSurface {
    /// All 3 surface placements in upstream declaration order (`types.ts:37`).
    pub const ALL: [Self; 3] = [Self::Current, Self::Shadowed, Self::LogOnly];

    /// Stable wire string (`types.ts:37`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Shadowed => "shadowed",
            Self::LogOnly => "log-only",
        }
    }

    /// Parse one wire surface string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "current" => Some(Self::Current),
            "shadowed" => Some(Self::Shadowed),
            "log-only" => Some(Self::LogOnly),
            _ => None,
        }
    }
}

impl fmt::Display for SessionEventSurface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionEventSurface {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of current, shadowed, log-only",
                format!("raw_len={}", s.len()),
                "harness-session-query::SessionEventSurface::from_str (types.ts:37)",
                "use current, shadowed, or log-only",
            )
        })
    }
}

/// Source availability predicates understood by logical-session filters (`types.ts:205`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionAvailability {
    /// `'live'`
    Live,
    /// `'persisted'`
    Persisted,
}

impl SessionAvailability {
    /// Both availability values in upstream declaration order (`types.ts:205`).
    pub const ALL: [Self; 2] = [Self::Live, Self::Persisted];

    /// Stable wire string (`types.ts:205`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Persisted => "persisted",
        }
    }

    /// Parse one wire availability string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "live" => Some(Self::Live),
            "persisted" => Some(Self::Persisted),
            _ => None,
        }
    }
}

impl fmt::Display for SessionAvailability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionAvailability {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of live, persisted",
                format!("raw_len={}", s.len()),
                "harness-session-query::SessionAvailability::from_str (types.ts:205)",
                "use live or persisted",
            )
        })
    }
}

/// Persistence format status reported on a [`SessionRecord`] (`types.ts:48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionFormatStatus {
    /// `'current'`
    Current,
    /// `'migration-required'`
    MigrationRequired,
}

impl SessionFormatStatus {
    /// Both format statuses in upstream declaration order (`types.ts:48`).
    pub const ALL: [Self; 2] = [Self::Current, Self::MigrationRequired];

    /// Stable wire string (`types.ts:48`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::MigrationRequired => "migration-required",
        }
    }

    /// Parse one wire format status string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "current" => Some(Self::Current),
            "migration-required" => Some(Self::MigrationRequired),
            _ => None,
        }
    }
}

impl fmt::Display for SessionFormatStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionFormatStatus {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of current, migration-required",
                format!("raw_len={}", s.len()),
                "harness-session-query::SessionFormatStatus::from_str (types.ts:48)",
                "use current or migration-required",
            )
        })
    }
}

/// Coarse product classification of a Session (`core/session/src/types.ts:155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionOrigin {
    /// `'subagent'`
    Subagent,
    /// `'side'`
    Side,
    /// `'rewind'`
    Rewind,
}

impl SessionOrigin {
    /// All 3 session origin classifications.
    pub const ALL: [Self; 3] = [Self::Subagent, Self::Side, Self::Rewind];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subagent => "subagent",
            Self::Side => "side",
            Self::Rewind => "rewind",
        }
    }

    /// Parse one wire origin string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "subagent" => Some(Self::Subagent),
            "side" => Some(Self::Side),
            "rewind" => Some(Self::Rewind),
            _ => None,
        }
    }
}

impl fmt::Display for SessionOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SessionOrigin {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of subagent, side, rewind",
                format!("raw_len={}", s.len()),
                "harness-session-query::SessionOrigin::from_str (core/session/src/types.ts:155)",
                "use subagent, side, or rewind",
            )
        })
    }
}

/// Provider-owned opaque continuation token returned by session search (`cursor.ts:5-15`).
///
/// Enforces non-empty and bounded UTF-8 byte length ([`MAX_CURSOR_BYTES`]).
/// `Debug` redacts the token value to byte length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SessionSearchCursor(String);

impl SessionSearchCursor {
    /// Brand a non-empty bounded cursor string (`cursor.ts:12-14`).
    pub fn new(value: impl Into<String>) -> Result<Self, SessionQueryError> {
        let value = value.into();
        let location = "harness-session-query::SessionSearchCursor::new (cursor.ts:12-14)";
        if value.is_empty() {
            return Err(SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidCursor,
                "session-search cursor must be non-empty",
                location,
                "provide a non-empty opaque cursor token",
            ));
        }
        if value.len() > MAX_CURSOR_BYTES {
            return Err(SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidCursor,
                format!("session-search cursor exceeds {MAX_CURSOR_BYTES}-byte limit"),
                location,
                "bound cursor size within MAX_CURSOR_BYTES",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying opaque cursor string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Byte length of the cursor token.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Always `false` for a constructed cursor.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Consume the brand and return the owned string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for SessionSearchCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionSearchCursor(<{} bytes>)", self.0.len())
    }
}

// ---------------------------------------------------------------------------
// Injected SessionHeader / SessionRecord / Event shapes
// ---------------------------------------------------------------------------

/// Injected immutable session header (`core/session/src/types.ts:95-146`, `sources.ts:11-24`).
///
/// `Debug` redacts `cwd` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionHeader {
    /// Session identifier.
    pub id: SessionId,
    /// Non-negative Unix epoch milliseconds when the session was created.
    pub created_at: i64,
    /// Optional canonical working directory (redacted in `Debug`).
    pub cwd: Option<String>,
    /// Optional parent session id.
    pub parent_session: Option<SessionId>,
    /// Whether this session contains a fork-inherited prefix.
    pub is_seeded: bool,
    /// Optional coarse product classification (`subagent`, `side`, `rewind`).
    pub origin: Option<SessionOrigin>,
    /// Optional delegation depth (absent treated as `0`).
    pub delegation_depth: Option<u32>,
}

impl fmt::Debug for SessionHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHeader")
            .field("id", &self.id)
            .field("created_at", &self.created_at)
            .field("cwd_len", &self.cwd.as_ref().map(String::len))
            .field("parent_session", &self.parent_session)
            .field("is_seeded", &self.is_seeded)
            .field("origin", &self.origin)
            .field("delegation_depth", &self.delegation_depth)
            .finish()
    }
}

/// Reject incompatible observations of one logical session source (`sources.ts:11-25`).
pub fn assert_session_headers_compatible(
    a: &SessionHeader,
    b: &SessionHeader,
) -> Result<(), SessionQueryError> {
    if a.id != b.id
        || a.created_at != b.created_at
        || a.cwd != b.cwd
        || a.parent_session != b.parent_session
        || a.is_seeded != b.is_seeded
        || a.delegation_depth.unwrap_or(0) != b.delegation_depth.unwrap_or(0)
    {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQuerySourceConflict,
            format!("session source headers conflict for session \"{}\"", a.id),
            "harness-session-query::assert_session_headers_compatible (sources.ts:11-25)",
            "reconcile conflicting live and persisted session header observations",
        ));
    }
    Ok(())
}

/// Lightweight identity and source availability for one logical session (`types.ts:40-49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// Detached session header.
    pub header: SessionHeader,
    /// Whether the id currently exists in live sessions.
    pub live: bool,
    /// Whether the active persistence backend lists the id.
    pub persisted: bool,
    /// Optional persistence format status.
    pub format_status: Option<SessionFormatStatus>,
}

/// Lightweight metadata for one event within a logical session (`types.ts:74-85`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEventRecord {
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
}

/// Searchable semantic document derived from one session event (`types.ts:231-234`).
///
/// `Debug` redacts `text` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionEventSearchDocument {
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
    /// Extracted semantic text (redacted in `Debug`).
    pub text: String,
}

impl fmt::Debug for SessionEventSearchDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEventSearchDocument")
            .field("session_id", &self.session_id)
            .field("seq", &self.seq)
            .field("event_type", &self.event_type)
            .field("time", &self.time)
            .field("surface", &self.surface)
            .field("text_len", &self.text.len())
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Filter predicates & text filter (`types.ts:197-228`, `filters.ts:17-243`)
// ---------------------------------------------------------------------------

/// Inclusive numeric interval used by time, created-at, and sequence filters (`types.ts:197-202`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SessionResultRange {
    /// Inclusive lower bound.
    pub from: Option<f64>,
    /// Inclusive upper bound.
    pub to: Option<f64>,
}

impl SessionResultRange {
    /// Validate finite bounds and `from <= to` (`filters.ts:212-223`).
    pub fn validate(&self, name: &str) -> Result<(), SessionQueryError> {
        let location = "harness-session-query::SessionResultRange::validate (filters.ts:212-223)";
        if let Some(from) = self.from {
            if !from.is_finite() {
                return Err(SessionQueryError::new(
                    SessionQueryErrorCode::SessionQueryInvalidFilter,
                    format!("session {name} filter from must be finite"),
                    location,
                    "supply a finite numeric lower bound",
                ));
            }
        }
        if let Some(to) = self.to {
            if !to.is_finite() {
                return Err(SessionQueryError::new(
                    SessionQueryErrorCode::SessionQueryInvalidFilter,
                    format!("session {name} filter to must be finite"),
                    location,
                    "supply a finite numeric upper bound",
                ));
            }
        }
        if let (Some(from), Some(to)) = (self.from, self.to) {
            if from > to {
                return Err(SessionQueryError::new(
                    SessionQueryErrorCode::SessionQueryInvalidFilter,
                    format!("session {name} filter from must be less than or equal to to"),
                    location,
                    "ensure range.from <= range.to",
                ));
            }
        }
        Ok(())
    }

    /// Check whether `value` lies within `[from, to]` (`filters.ts:225-228`).
    pub fn matches(&self, value: f64) -> bool {
        self.from.is_none_or(|f| value >= f) && self.to.is_none_or(|t| value <= t)
    }
}

/// One logical-session predicate (`types.ts:211-216`).
///
/// A filter slice is ANDed; `values` within a clause are ORed.
/// `Debug` redacts `Cwd` path values to counts/lengths.
#[derive(Clone, PartialEq)]
pub enum SessionResultFilter {
    /// Match `header.id`.
    Id(Vec<SessionId>),
    /// Match `header.cwd` (including `None`).
    Cwd(Vec<Option<String>>),
    /// Match `header.created_at` against an inclusive range.
    CreatedAt(SessionResultRange),
    /// Match `header.parent_session` (including `None`).
    Parent(Vec<Option<SessionId>>),
    /// Match `live` or `persisted` availability flags.
    Availability(Vec<SessionAvailability>),
}

impl fmt::Debug for SessionResultFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Id(v) => f.debug_tuple("Id").field(&v.len()).finish(),
            Self::Cwd(v) => f.debug_tuple("Cwd").field(&v.len()).finish(),
            Self::CreatedAt(r) => f.debug_tuple("CreatedAt").field(r).finish(),
            Self::Parent(v) => f.debug_tuple("Parent").field(&v.len()).finish(),
            Self::Availability(v) => f.debug_tuple("Availability").field(v).finish(),
        }
    }
}

/// One event predicate (`types.ts:222-227`).
///
/// `Debug` redacts `Text` payload to byte length only.
#[derive(Clone, PartialEq)]
pub enum SessionEventResultFilter {
    /// Match `seq` against an inclusive range.
    Seq(SessionResultRange),
    /// Match `time` against an inclusive range.
    Time(SessionResultRange),
    /// Match `event_type` against any listed type string.
    Type(Vec<String>),
    /// Match `surface` against any listed placement.
    Surface(Vec<SessionEventSurface>),
    /// Literal, case-insensitive, whitespace-flexible semantic-text scan.
    Text(String),
}

impl fmt::Debug for SessionEventResultFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Seq(r) => f.debug_tuple("Seq").field(r).finish(),
            Self::Time(r) => f.debug_tuple("Time").field(r).finish(),
            Self::Type(v) => f.debug_tuple("Type").field(&v.len()).finish(),
            Self::Surface(v) => f.debug_tuple("Surface").field(v).finish(),
            Self::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
        }
    }
}

/// Event metadata predicates accepted by full-text search providers (`types.ts:230`).
#[derive(Debug, Clone, PartialEq)]
pub enum SessionEventMetadataFilter {
    /// Match `seq` against an inclusive range.
    Seq(SessionResultRange),
    /// Match `time` against an inclusive range.
    Time(SessionResultRange),
    /// Match `event_type` against any listed type string.
    Type(Vec<String>),
    /// Match `surface` against any listed placement.
    Surface(Vec<SessionEventSurface>),
}

/// Pure-`std` compiled literal, case-insensitive, whitespace-flexible text matcher
/// (`filters.ts:103-116`).
///
/// `Debug` redacts token strings to token count only.
#[derive(Clone, PartialEq, Eq)]
pub struct CompiledSessionTextFilter {
    tokens_lower: Vec<String>,
}

impl fmt::Debug for CompiledSessionTextFilter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSessionTextFilter")
            .field("token_count", &self.tokens_lower.len())
            .finish()
    }
}

impl CompiledSessionTextFilter {
    /// Number of whitespace-delimited literal tokens.
    pub fn token_count(&self) -> usize {
        self.tokens_lower.len()
    }

    /// Test whether `haystack` contains a literal case-insensitive, whitespace-flexible
    /// match for the compiled tokens (`filters.ts:103-116,154-156`).
    pub fn matches(&self, haystack: &str) -> bool {
        let k = self.tokens_lower.len();
        if k == 0 {
            return false;
        }
        if k == 1 {
            let needle = &self.tokens_lower[0];
            return haystack
                .split(is_js_whitespace)
                .filter(|w| !w.is_empty())
                .any(|word| word.to_lowercase().contains(needle.as_str()));
        }
        // For k >= 2 tokens t_0 \s+ t_1 \s+ ... \s+ t_{k-1}:
        // Because tokens contain no whitespace, a match exists iff there is a contiguous
        // window of k non-empty whitespace-delimited words W[i..i+k] where:
        //   W[i].ends_with(t_0), W[i+1..i+k-1] == t[1..k-1], W[i+k-1].starts_with(t_{k-1}).
        let words: Vec<String> = haystack
            .split(is_js_whitespace)
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect();
        if words.len() < k {
            return false;
        }
        let last = k - 1;
        for window in words.windows(k) {
            if !window[0].ends_with(self.tokens_lower[0].as_str()) {
                continue;
            }
            if !window[last].starts_with(self.tokens_lower[last].as_str()) {
                continue;
            }
            if (1..last).all(|idx| window[idx] == self.tokens_lower[idx]) {
                return true;
            }
        }
        false
    }
}

/// Compile a literal case-insensitive, whitespace-flexible semantic-text filter
/// without regex syntax interpretation (`filters.ts:103-116`).
pub fn compile_session_text_filter(text: &str) -> Result<CompiledSessionTextFilter, SessionQueryError> {
    let location = "harness-session-query::compile_session_text_filter (filters.ts:103-116)";
    if text.len() > MAX_QUERY_BYTES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!("session text filter exceeds {MAX_QUERY_BYTES}-byte limit"),
            location,
            "bound text filter length within MAX_QUERY_BYTES",
        ));
    }
    let trimmed = text.trim_matches(is_js_whitespace);
    if trimmed.is_empty() {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "session text filter must contain non-whitespace text",
            location,
            "provide non-whitespace literal search text",
        ));
    }
    let tokens_lower: Vec<String> = trimmed
        .split(is_js_whitespace)
        .filter(|part| !part.is_empty())
        .map(str::to_lowercase)
        .collect();
    if tokens_lower.len() > MAX_TEXT_FILTER_TOKENS {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!("session text filter exceeds {MAX_TEXT_FILTER_TOKENS}-token limit"),
            location,
            "reduce the number of whitespace-separated terms",
        ));
    }
    Ok(CompiledSessionTextFilter { tokens_lower })
}

fn validate_session_filters(filters: &[SessionResultFilter]) -> Result<(), SessionQueryError> {
    let location = "harness-session-query::validate_session_filters (filters.ts:44-67)";
    if filters.len() > MAX_FILTERS {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!("session filters exceed {MAX_FILTERS}-clause limit"),
            location,
            "reduce the number of session filter clauses",
        ));
    }
    let mut total_values: usize = 0;
    for filter in filters {
        let count = match filter {
            SessionResultFilter::Id(v) => v.len(),
            SessionResultFilter::Cwd(v) => v.len(),
            SessionResultFilter::Parent(v) => v.len(),
            SessionResultFilter::Availability(v) => v.len(),
            SessionResultFilter::CreatedAt(range) => {
                range.validate("created-at")?;
                0
            }
        };
        total_values = total_values.checked_add(count).ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "session filter value count overflow",
                location,
                "reduce filter value counts",
            )
        })?;
        if total_values > MAX_FILTER_VALUES {
            return Err(SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                format!("session filter values exceed {MAX_FILTER_VALUES} limit"),
                location,
                "reduce total filter values",
            ));
        }
    }
    Ok(())
}

fn validate_event_metadata_filters(
    filters: &[SessionEventMetadataFilter],
) -> Result<(), SessionQueryError> {
    let location = "harness-session-query::validate_event_metadata_filters (filters.ts:74-95)";
    if filters.len() > MAX_FILTERS {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!("event filters exceed {MAX_FILTERS}-clause limit"),
            location,
            "reduce the number of event filter clauses",
        ));
    }
    let mut total_values: usize = 0;
    for filter in filters {
        let count = match filter {
            SessionEventMetadataFilter::Seq(range) => {
                range.validate("seq")?;
                0
            }
            SessionEventMetadataFilter::Time(range) => {
                range.validate("time")?;
                0
            }
            SessionEventMetadataFilter::Type(v) => v.len(),
            SessionEventMetadataFilter::Surface(v) => v.len(),
        };
        total_values = total_values.checked_add(count).ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "event filter value count overflow",
                location,
                "reduce filter value counts",
            )
        })?;
        if total_values > MAX_FILTER_VALUES {
            return Err(SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                format!("event filter values exceed {MAX_FILTER_VALUES} limit"),
                location,
                "reduce total filter values",
            ));
        }
    }
    Ok(())
}

/// Apply ANDed logical-session filters while preserving input order (`filters.ts:18-24`).
pub fn filter_session_results(
    records: &[SessionRecord],
    filters: &[SessionResultFilter],
) -> Result<Vec<SessionRecord>, SessionQueryError> {
    let location = "harness-session-query::filter_session_results (filters.ts:18-24)";
    if records.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("session record input exceeds {MAX_ITEMS_PER_CALL} limit"),
            location,
            "bound record slice within MAX_ITEMS_PER_CALL",
        ));
    }
    validate_session_filters(filters)?;
    let mut out = Vec::new();
    for record in records {
        let accepted = filters.iter().all(|filter| match filter {
            SessionResultFilter::Id(values) => values.contains(&record.header.id),
            SessionResultFilter::Cwd(values) => values.contains(&record.header.cwd),
            SessionResultFilter::CreatedAt(range) => range.matches(record.header.created_at as f64),
            SessionResultFilter::Parent(values) => values.contains(&record.header.parent_session),
            SessionResultFilter::Availability(values) => values.iter().any(|avail| match avail {
                SessionAvailability::Live => record.live,
                SessionAvailability::Persisted => record.persisted,
            }),
        });
        if accepted {
            out.push(record.clone());
        }
    }
    Ok(out)
}

/// Apply ANDed event filters (metadata + literal text) to extracted semantic documents
/// while preserving input order (`filters.ts:32-38`).
pub fn filter_session_event_documents(
    documents: &[SessionEventSearchDocument],
    filters: &[SessionEventResultFilter],
) -> Result<Vec<SessionEventSearchDocument>, SessionQueryError> {
    let location = "harness-session-query::filter_session_event_documents (filters.ts:32-38)";
    if documents.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("event document input exceeds {MAX_ITEMS_PER_CALL} limit"),
            location,
            "bound document slice within MAX_ITEMS_PER_CALL",
        ));
    }
    if filters.len() > MAX_FILTERS {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!("event filters exceed {MAX_FILTERS}-clause limit"),
            location,
            "reduce the number of event filter clauses",
        ));
    }

    enum CompiledEventPredicate<'a> {
        Seq(SessionResultRange),
        Time(SessionResultRange),
        Type(&'a [String]),
        Surface(&'a [SessionEventSurface]),
        Text(CompiledSessionTextFilter),
    }

    let mut total_values: usize = 0;
    let mut compiled = Vec::with_capacity(filters.len());
    for filter in filters {
        match filter {
            SessionEventResultFilter::Seq(range) => {
                range.validate("seq")?;
                compiled.push(CompiledEventPredicate::Seq(*range));
            }
            SessionEventResultFilter::Time(range) => {
                range.validate("time")?;
                compiled.push(CompiledEventPredicate::Time(*range));
            }
            SessionEventResultFilter::Type(values) => {
                total_values = total_values.checked_add(values.len()).ok_or_else(|| {
                    SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryInvalidFilter,
                        "event filter value count overflow",
                        location,
                        "reduce filter values",
                    )
                })?;
                if total_values > MAX_FILTER_VALUES {
                    return Err(SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryInvalidFilter,
                        format!("event filter values exceed {MAX_FILTER_VALUES} limit"),
                        location,
                        "reduce total filter values",
                    ));
                }
                compiled.push(CompiledEventPredicate::Type(values));
            }
            SessionEventResultFilter::Surface(values) => {
                total_values = total_values.checked_add(values.len()).ok_or_else(|| {
                    SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryInvalidFilter,
                        "event filter value count overflow",
                        location,
                        "reduce filter values",
                    )
                })?;
                if total_values > MAX_FILTER_VALUES {
                    return Err(SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryInvalidFilter,
                        format!("event filter values exceed {MAX_FILTER_VALUES} limit"),
                        location,
                        "reduce total filter values",
                    ));
                }
                compiled.push(CompiledEventPredicate::Surface(values));
            }
            SessionEventResultFilter::Text(text) => {
                compiled.push(CompiledEventPredicate::Text(compile_session_text_filter(
                    text,
                )?));
            }
        }
    }

    let mut out = Vec::new();
    for doc in documents {
        let accepted = compiled.iter().all(|pred| match pred {
            CompiledEventPredicate::Seq(range) => range.matches(doc.seq as f64),
            CompiledEventPredicate::Time(range) => range.matches(doc.time as f64),
            CompiledEventPredicate::Type(values) => values.iter().any(|t| t == &doc.event_type),
            CompiledEventPredicate::Surface(values) => values.contains(&doc.surface),
            CompiledEventPredicate::Text(matcher) => matcher.matches(&doc.text),
        });
        if accepted {
            out.push(doc.clone());
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Injected Event shapes, Extraction, Documents, List Metadata
// (`extraction.ts`, `documents.ts`, `list-metadata.ts`)
// ---------------------------------------------------------------------------

/// Image attachment metadata for markdown rendering (`markdown.ts:238-240`).
#[derive(Clone, PartialEq, Eq)]
pub struct ImageAttachmentRef {
    /// Optional display filename (redacted in `Debug`).
    pub name: Option<String>,
    /// Image width in pixels.
    pub width: u64,
    /// Image height in pixels.
    pub height: u64,
    /// Payload size in bytes.
    pub bytes: u64,
}

impl fmt::Debug for ImageAttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageAttachmentRef")
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// File attachment metadata for markdown rendering (`markdown.ts:242-244`).
#[derive(Clone, PartialEq, Eq)]
pub struct FileAttachmentRef {
    /// Optional display filename (redacted in `Debug`).
    pub name: Option<String>,
    /// Payload size in bytes.
    pub bytes: u64,
}

impl fmt::Debug for FileAttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileAttachmentRef")
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("bytes", &self.bytes)
            .finish()
    }
}

/// Injected content block carried by user, assistant, or tool-result messages
/// (`extraction.ts:66-80`, `markdown.ts:199-216`).
#[derive(Clone, PartialEq, Eq)]
pub enum SessionContentBlock {
    /// Plain text block.
    Text(String),
    /// Model reasoning block (excluded from semantic text extraction & markdown).
    Reasoning(String),
    /// Embedded tool-call block (`extraction.ts:74-75`, `markdown.ts:127`).
    ToolCall {
        /// Tool name.
        name: String,
        /// Raw JSON arguments text.
        arguments: String,
    },
    /// Image attachment block (excluded from extraction, labeled in markdown).
    Image(ImageAttachmentRef),
    /// File attachment block (excluded from extraction, labeled in markdown).
    File(FileAttachmentRef),
    /// Unknown merge-extensible content block (contributes nothing).
    Unknown,
}

impl fmt::Debug for SessionContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "Text(<{} bytes>)", t.len()),
            Self::Reasoning(t) => write!(f, "Reasoning(<{} bytes>)", t.len()),
            Self::ToolCall { name, arguments } => f
                .debug_struct("ToolCall")
                .field("name", name)
                .field("arguments_len", &arguments.len())
                .finish(),
            Self::Image(img) => f.debug_tuple("Image").field(img).finish(),
            Self::File(file) => f.debug_tuple("File").field(file).finish(),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Injected `turn/end` reason (`extraction.ts:45-60`).
#[derive(Clone, PartialEq, Eq)]
pub enum TurnEndReason {
    /// `'error'` with error message.
    Error {
        /// Error diagnostic message (redacted in `Debug`).
        message: String,
    },
    /// `'aborted'`
    Aborted,
    /// `'max-tokens'`
    MaxTokens,
    /// `'interrupted'`
    Interrupted,
    /// `'completed'`
    Completed,
    /// Unknown merge-extensible turn-end reason.
    Unknown,
}

impl fmt::Debug for TurnEndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Error { message } => f
                .debug_struct("Error")
                .field("message_len", &message.len())
                .finish(),
            Self::Aborted => f.write_str("Aborted"),
            Self::MaxTokens => f.write_str("MaxTokens"),
            Self::Interrupted => f.write_str("Interrupted"),
            Self::Completed => f.write_str("Completed"),
            Self::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Injected todo item carried by `todo/write` (`extraction.ts:29`).
#[derive(Clone, PartialEq, Eq)]
pub struct TodoItem {
    /// Todo status label.
    pub status: String,
    /// Todo body text (redacted in `Debug`).
    pub content: String,
}

impl fmt::Debug for TodoItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TodoItem")
            .field("status", &self.status)
            .field("content_len", &self.content.len())
            .finish()
    }
}

/// Optional error metadata attached to `tool/result` (`extraction.ts:25-26`, `markdown.ts:224-230`).
#[derive(Clone, PartialEq, Eq)]
pub struct ToolErrorInfo {
    /// Error class name.
    pub name: Option<String>,
    /// Machine-readable error code.
    pub code: Option<String>,
    /// Optional human-readable error reason (redacted in `Debug`).
    pub reason: Option<String>,
}

impl fmt::Debug for ToolErrorInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolErrorInfo")
            .field("name", &self.name)
            .field("code", &self.code)
            .field("reason_len", &self.reason.as_ref().map(String::len))
            .finish()
    }
}

/// Provenance of a `user/message` event (`list-metadata.ts:19`, `markdown.ts:118`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserMessageSourceKind {
    /// Human-authored user prompt (`source.kind === 'user'`).
    User,
    /// Non-human injected source (e.g. system/reminder).
    Other(String),
}

/// Surface operation recorded on a session event (`markdown.ts:118,124,142`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SurfaceOp {
    /// `'append'`
    #[default]
    Append,
    /// `'replace'`
    Replace,
    /// Event does not mutate the model surface.
    None,
}

/// Injected session event payload (`extraction.ts:15-43`, `list-metadata.ts:14-24`, `markdown.ts:110-156`).
#[derive(Clone, PartialEq, Eq)]
pub enum SessionEventPayload {
    /// `'user/message'`
    UserMessage {
        /// Whether this prompt came from the human user.
        source_kind: UserMessageSourceKind,
        /// Message content blocks.
        content: Vec<SessionContentBlock>,
    },
    /// `'assistant/message'`
    AssistantMessage {
        /// Message content blocks.
        content: Vec<SessionContentBlock>,
    },
    /// `'tool/call'`
    ToolCall {
        /// Tool call identifier pairing with `tool/result`.
        call_id: String,
        /// Tool name.
        name: String,
        /// Raw JSON arguments string (redacted in `Debug`).
        arguments: String,
    },
    /// `'tool/result'`
    ToolResult {
        /// Matching tool call identifier.
        tool_call_id: String,
        /// Tool output content blocks.
        content: Vec<SessionContentBlock>,
        /// Whether the tool result indicates an error.
        is_error: bool,
        /// Optional structured tool error metadata.
        error: Option<ToolErrorInfo>,
    },
    /// `'todo/write'`
    TodoWrite {
        /// Updated todo list.
        todos: Vec<TodoItem>,
    },
    /// `'turn/start'`
    TurnStart,
    /// `'turn/end'`
    TurnEnd {
        /// Reason the turn terminated.
        reason: TurnEndReason,
    },
    /// `'step/start'`
    StepStart,
    /// `'step/end'`
    StepEnd,
    /// `'assistant/attempt'`
    AssistantAttempt,
    /// `'request/header'`
    RequestHeader,
    /// `'session/title'`
    SessionTitle {
        /// Updated session title (redacted in `Debug`).
        title: String,
    },
    /// Any unknown/extension event type.
    Unknown {
        /// Event discriminant string.
        event_type: String,
    },
}

impl SessionEventPayload {
    /// Wire event discriminant (`extraction.ts:16-42`).
    pub fn event_type(&self) -> &str {
        match self {
            Self::UserMessage { .. } => "user/message",
            Self::AssistantMessage { .. } => "assistant/message",
            Self::ToolCall { .. } => "tool/call",
            Self::ToolResult { .. } => "tool/result",
            Self::TodoWrite { .. } => "todo/write",
            Self::TurnStart => "turn/start",
            Self::TurnEnd { .. } => "turn/end",
            Self::StepStart => "step/start",
            Self::StepEnd => "step/end",
            Self::AssistantAttempt => "assistant/attempt",
            Self::RequestHeader => "request/header",
            Self::SessionTitle { .. } => "session/title",
            Self::Unknown { event_type } => event_type.as_str(),
        }
    }
}

impl fmt::Debug for SessionEventPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserMessage {
                source_kind,
                content,
            } => f
                .debug_struct("UserMessage")
                .field("source_kind", source_kind)
                .field("content_len", &content.len())
                .finish(),
            Self::AssistantMessage { content } => f
                .debug_struct("AssistantMessage")
                .field("content_len", &content.len())
                .finish(),
            Self::ToolCall {
                call_id,
                name,
                arguments,
            } => f
                .debug_struct("ToolCall")
                .field("call_id", call_id)
                .field("name", name)
                .field("arguments_len", &arguments.len())
                .finish(),
            Self::ToolResult {
                tool_call_id,
                content,
                is_error,
                error,
            } => f
                .debug_struct("ToolResult")
                .field("tool_call_id", tool_call_id)
                .field("content_len", &content.len())
                .field("is_error", is_error)
                .field("error", error)
                .finish(),
            Self::TodoWrite { todos } => f
                .debug_struct("TodoWrite")
                .field("todos_len", &todos.len())
                .finish(),
            Self::TurnStart => f.write_str("TurnStart"),
            Self::TurnEnd { reason } => f.debug_struct("TurnEnd").field("reason", reason).finish(),
            Self::StepStart => f.write_str("StepStart"),
            Self::StepEnd => f.write_str("StepEnd"),
            Self::AssistantAttempt => f.write_str("AssistantAttempt"),
            Self::RequestHeader => f.write_str("RequestHeader"),
            Self::SessionTitle { title } => f
                .debug_struct("SessionTitle")
                .field("title_len", &title.len())
                .finish(),
            Self::Unknown { event_type } => f
                .debug_struct("Unknown")
                .field("event_type", event_type)
                .finish(),
        }
    }
}

/// Complete injected session event record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEventInput {
    /// Monotonic event sequence number.
    pub seq: i64,
    /// Event timestamp in Unix epoch milliseconds.
    pub time: i64,
    /// Surface operation (`append`, `replace`, or `none`).
    pub surface_op: SurfaceOp,
    /// Typed event payload.
    pub payload: SessionEventPayload,
}

fn push_bounded(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    let next = out.len().checked_add(piece.len()).ok_or_else(|| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "output byte length overflow",
            location,
            "reduce input size",
        )
    })?;
    if next > max_bytes {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("output exceeds {max_bytes}-byte limit"),
            location,
            "bound input text size",
        ));
    }
    out.push_str(piece);
    Ok(())
}

fn join_text_bounded(
    parts: &[&str],
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SessionQueryError> {
    let mut out = String::new();
    for part in parts {
        let trimmed = part.trim_matches(is_js_whitespace);
        if trimmed.is_empty() {
            continue;
        }
        if !out.is_empty() {
            push_bounded(&mut out, "\n", max_bytes, location)?;
        }
        push_bounded(&mut out, trimmed, max_bytes, location)?;
    }
    Ok(out)
}

fn extract_content_text(
    blocks: &[SessionContentBlock],
    location: &'static str,
) -> Result<String, SessionQueryError> {
    if blocks.len() > MAX_BLOCKS_PER_EVENT {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("content blocks exceed {MAX_BLOCKS_PER_EVENT} limit"),
            location,
            "bound content block count per event",
        ));
    }
    let mut parts: Vec<&str> = Vec::new();
    for block in blocks {
        match block {
            SessionContentBlock::Text(text) => parts.push(text.as_str()),
            SessionContentBlock::ToolCall { name, arguments } => {
                parts.push(name.as_str());
                parts.push(arguments.as_str());
            }
            SessionContentBlock::Reasoning(_)
            | SessionContentBlock::Image(_)
            | SessionContentBlock::File(_)
            | SessionContentBlock::Unknown => {}
        }
    }
    join_text_bounded(&parts, MAX_TEXT_BYTES, location)
}

/// Extract searchable semantic text from one first-party session event (`extraction.ts:15-87`).
pub fn extract_session_event_text(event: &SessionEventInput) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::extract_session_event_text (extraction.ts:15-87)";
    match &event.payload {
        SessionEventPayload::UserMessage { content, .. } => extract_content_text(content, location),
        SessionEventPayload::AssistantMessage { content } => extract_content_text(content, location),
        SessionEventPayload::ToolCall {
            name, arguments, ..
        } => join_text_bounded(&[name.as_str(), arguments.as_str()], MAX_TEXT_BYTES, location),
        SessionEventPayload::ToolResult { content, error, .. } => {
            let body = extract_content_text(content, location)?;
            let err_name = error
                .as_ref()
                .and_then(|e| e.name.as_deref())
                .unwrap_or("");
            let err_code = error
                .as_ref()
                .and_then(|e| e.code.as_deref())
                .unwrap_or("");
            join_text_bounded(
                &[body.as_str(), err_name, err_code],
                MAX_TEXT_BYTES,
                location,
            )
        }
        SessionEventPayload::TodoWrite { todos } => {
            if todos.len() > MAX_BLOCKS_PER_EVENT {
                return Err(SessionQueryError::new(
                    SessionQueryErrorCode::SessionQueryInvalidLimit,
                    format!("todo items exceed {MAX_BLOCKS_PER_EVENT} limit"),
                    location,
                    "bound todo item count per event",
                ));
            }
            let mut parts: Vec<&str> = Vec::with_capacity(todos.len().saturating_mul(2));
            for todo in todos {
                parts.push(todo.status.as_str());
                parts.push(todo.content.as_str());
            }
            join_text_bounded(&parts, MAX_TEXT_BYTES, location)
        }
        SessionEventPayload::TurnEnd { reason } => match reason {
            TurnEndReason::Error { message } => {
                join_text_bounded(&["error", message.as_str()], MAX_TEXT_BYTES, location)
            }
            TurnEndReason::Aborted => Ok("aborted".to_owned()),
            TurnEndReason::MaxTokens => Ok("max-tokens".to_owned()),
            TurnEndReason::Interrupted => Ok("interrupted".to_owned()),
            TurnEndReason::Completed | TurnEndReason::Unknown => Ok(String::new()),
        },
        SessionEventPayload::TurnStart
        | SessionEventPayload::StepStart
        | SessionEventPayload::StepEnd
        | SessionEventPayload::AssistantAttempt
        | SessionEventPayload::RequestHeader
        | SessionEventPayload::SessionTitle { .. }
        | SessionEventPayload::Unknown { .. } => Ok(String::new()),
    }
}

/// Caller-injected folded surface sets for [`build_session_event_records`] and
/// [`build_session_event_search_documents`] (`documents.ts:56-75`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SurfaceClassification {
    /// Event sequence numbers currently on the model surface.
    pub current: BTreeSet<i64>,
    /// Event sequence numbers shadowed by later positional replacements.
    pub shadowed: BTreeSet<i64>,
}

impl SurfaceClassification {
    /// Classify a single sequence number matching `documents.ts:69-73`.
    pub fn classify(&self, seq: i64) -> SessionEventSurface {
        if self.shadowed.contains(&seq) {
            SessionEventSurface::Shadowed
        } else if self.current.contains(&seq) {
            SessionEventSurface::Current
        } else {
            SessionEventSurface::LogOnly
        }
    }
}

/// Project a raw event log into lightweight surface-aware event records (`documents.ts:15-27`).
pub fn build_session_event_records(
    session_id: &SessionId,
    events: &[SessionEventInput],
    surfaces: &SurfaceClassification,
) -> Result<Vec<SessionEventRecord>, SessionQueryError> {
    let location = "harness-session-query::build_session_event_records (documents.ts:15-27)";
    if events.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("event count exceeds {MAX_ITEMS_PER_CALL} limit"),
            location,
            "bound event count within MAX_ITEMS_PER_CALL",
        ));
    }
    let mut records = Vec::with_capacity(events.len());
    for event in events {
        records.push(SessionEventRecord {
            session_id: session_id.clone(),
            seq: event.seq,
            event_type: event.payload.event_type().to_owned(),
            time: event.time,
            surface: surfaces.classify(event.seq),
        });
    }
    Ok(records)
}

/// Build first-party semantic documents for one raw event log, omitting events with
/// empty extracted text (`documents.ts:36-54`).
pub fn build_session_event_search_documents(
    session_id: &SessionId,
    events: &[SessionEventInput],
    surfaces: &SurfaceClassification,
) -> Result<Vec<SessionEventSearchDocument>, SessionQueryError> {
    let location = "harness-session-query::build_session_event_search_documents (documents.ts:36-54)";
    if events.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("event count exceeds {MAX_ITEMS_PER_CALL} limit"),
            location,
            "bound event count within MAX_ITEMS_PER_CALL",
        ));
    }
    let mut docs = Vec::new();
    for event in events {
        let text = extract_session_event_text(event)?;
        if text.is_empty() {
            continue;
        }
        docs.push(SessionEventSearchDocument {
            session_id: session_id.clone(),
            seq: event.seq,
            event_type: event.payload.event_type().to_owned(),
            time: event.time,
            surface: surfaces.classify(event.seq),
            text,
        });
    }
    Ok(docs)
}

/// Persisted facts used to summarize a cold Session (`types.ts:30-35`, `list-metadata.ts:14-35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionListMetadata {
    /// Whether the folded prefix contains no turn.
    pub blank: bool,
    /// Latest human-authored prompt time in the folded prefix.
    pub last_prompt_at: Option<i64>,
}

/// Initial state for `sessionListMetadata` (`list-metadata.ts:30`).
pub const fn init_session_list_metadata() -> SessionListMetadata {
    SessionListMetadata {
        blank: true,
        last_prompt_at: None,
    }
}

/// Advance blankness and human-prompt recency by one event (`list-metadata.ts:14-25`).
pub fn apply_session_list_metadata(
    state: SessionListMetadata,
    event: &SessionEventInput,
) -> SessionListMetadata {
    let blank = state.blank && !matches!(event.payload, SessionEventPayload::TurnStart);
    let last_prompt_at = match &event.payload {
        SessionEventPayload::UserMessage {
            source_kind: UserMessageSourceKind::User,
            ..
        } => Some(event.time),
        _ => state.last_prompt_at,
    };
    SessionListMetadata {
        blank,
        last_prompt_at,
    }
}

/// Fold a slice of events into [`SessionListMetadata`] (`list-metadata.ts:27-35`).
pub fn fold_session_list_metadata(
    events: &[SessionEventInput],
) -> Result<SessionListMetadata, SessionQueryError> {
    if events.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("event count exceeds {MAX_ITEMS_PER_CALL} limit"),
            "harness-session-query::fold_session_list_metadata (list-metadata.ts:14-35)",
            "bound event count within MAX_ITEMS_PER_CALL",
        ));
    }
    let mut state = init_session_list_metadata();
    for event in events {
        state = apply_session_list_metadata(state, event);
    }
    Ok(state)
}

// ---------------------------------------------------------------------------
// SQLite query normalization, SQL WHERE, fingerprint, snippet (`query.ts`)
// ---------------------------------------------------------------------------

/// Reject prospective SQLite binding growth beyond [`SQLITE_PORTABLE_VARIABLE_LIMIT`]
/// (`query.ts:36-43`).
pub fn assert_portable_binding_count(count: usize) -> Result<(), SessionQueryError> {
    if count > SQLITE_PORTABLE_VARIABLE_LIMIT {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!(
                "session-search request exceeds SQLite's portable {SQLITE_PORTABLE_VARIABLE_LIMIT}-variable limit; reduce filter values"
            ),
            "harness-session-query::assert_portable_binding_count (query.ts:36-43)",
            "reduce filter values below SQLITE_PORTABLE_VARIABLE_LIMIT",
        ));
    }
    Ok(())
}

/// Reject compiled outer predicates beyond [`SQLITE_FTS5_OUTER_PREDICATE_LIMIT`]
/// (`query.ts:49-56`).
pub fn assert_fts5_outer_predicate_count(count: usize) -> Result<(), SessionQueryError> {
    if count > SQLITE_FTS5_OUTER_PREDICATE_LIMIT {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            format!(
                "session-search request exceeds the supported SQLite FTS5 outer-predicate budget of {SQLITE_FTS5_OUTER_PREDICATE_LIMIT}; reduce filters"
            ),
            "harness-session-query::assert_fts5_outer_predicate_count (query.ts:49-56)",
            "reduce filters below SQLITE_FTS5_OUTER_PREDICATE_LIMIT",
        ));
    }
    Ok(())
}

/// Remove reserved marker collisions before text enters FTS5 or MATCH (`query.ts:224-229`).
pub fn sanitize_fts_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '\0' || ch == '\u{FDD0}' || ch == '\u{FDD1}' {
            out.push('\u{FFFD}');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Quote caller text as one FTS5 phrase so query syntax remains inert data (`query.ts:215-217`).
pub fn quote_fts_data(query: &str) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::quote_fts_data (query.ts:215-217)";
    if query.len() > MAX_QUERY_BYTES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidQuery,
            format!("FTS query exceeds {MAX_QUERY_BYTES}-byte limit"),
            location,
            "bound query size within MAX_QUERY_BYTES",
        ));
    }
    let mut out = String::with_capacity(query.len().saturating_add(2));
    out.push('"');
    for ch in query.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    Ok(out)
}

/// Trim, collapse whitespace runs to `' '`, reject empty or NUL, and sanitize reserved markers
/// (`query.ts:305-322`).
pub fn normalize_query(value: &str) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::normalize_query (query.ts:305-322)";
    if value.len() > MAX_QUERY_BYTES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidQuery,
            format!("session-search query exceeds {MAX_QUERY_BYTES}-byte limit"),
            location,
            "bound query size within MAX_QUERY_BYTES",
        ));
    }
    let mut collapsed = String::with_capacity(value.len());
    let mut in_ws = false;
    for ch in value.trim_matches(is_js_whitespace).chars() {
        if is_js_whitespace(ch) {
            if !in_ws && !collapsed.is_empty() {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            collapsed.push(ch);
            in_ws = false;
        }
    }
    if collapsed.is_empty() {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidQuery,
            "session-search query must contain non-whitespace text",
            location,
            "supply a non-empty search query",
        ));
    }
    if collapsed.contains('\0') {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidQuery,
            "session-search query must not contain NUL",
            location,
            "remove NUL bytes from the search query",
        ));
    }
    Ok(sanitize_fts_text(&collapsed))
}

/// Limit defaults needed to normalize a search request (`query.ts:59-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueryLimits {
    /// Page size used when the request omits one.
    pub default_limit: i64,
    /// Largest accepted page size.
    pub max_limit: i64,
}

/// Validate and resolve a page size against [`QueryLimits`] and [`SQLITE_MAX_PAGE_LIMIT`]
/// (`query.ts:352-364`).
pub fn normalize_limit(value: Option<i64>, limits: QueryLimits) -> Result<i64, SessionQueryError> {
    let limit = value.unwrap_or(limits.default_limit);
    let max_limit = limits.max_limit.min(SQLITE_MAX_PAGE_LIMIT);
    if max_limit < 1 || limit < 1 || limit > max_limit {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("session-search limit must be an integer between 1 and {max_limit}"),
            "harness-session-query::normalize_limit (query.ts:352-364)",
            "supply a limit between 1 and min(max_limit, SQLITE_MAX_PAGE_LIMIT)",
        ));
    }
    Ok(limit)
}

/// Parameterized SQL binding value (`query.ts:86`).
///
/// `Debug` redacts `Text` payloads to byte length.
#[derive(Clone, PartialEq)]
pub enum SqlBinding {
    /// Text parameter (redacted in `Debug`).
    Text(String),
    /// Numeric parameter (exact finite `f64`, formatted cleanly when integral).
    Number(f64),
}

impl fmt::Debug for SqlBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => write!(f, "SqlBinding::Text(<{} bytes>)", s.len()),
            Self::Number(n) => write!(f, "SqlBinding::Number({n})"),
        }
    }
}

/// Parameterized SQL predicate fragment (`query.ts:82-90`).
///
/// `Debug` redacts `params` via [`SqlBinding`] and reports `sql_len`.
#[derive(Clone, PartialEq)]
pub struct SqlWhere {
    /// SQL without the leading `WHERE`.
    pub sql: String,
    /// Bindings in placeholder order.
    pub params: Vec<SqlBinding>,
    /// Number of compiled predicates in `sql`.
    pub predicate_count: usize,
}

impl fmt::Debug for SqlWhere {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlWhere")
            .field("sql_len", &self.sql.len())
            .field("params_len", &self.params.len())
            .field("predicate_count", &self.predicate_count)
            .finish()
    }
}

fn append_list_bindings(
    params: &mut Vec<SqlBinding>,
    values: &[&str],
) -> Result<String, SessionQueryError> {
    let next = params.len().checked_add(values.len()).ok_or_else(|| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "SQL binding count overflow",
            "harness-session-query::append_list_bindings (query.ts:413-419)",
            "reduce filter values",
        )
    })?;
    assert_portable_binding_count(next)?;
    for value in values {
        params.push(SqlBinding::Text((*value).to_owned()));
    }
    let mut placeholders = String::with_capacity(values.len().saturating_mul(3));
    for i in 0..values.len() {
        if i > 0 {
            placeholders.push_str(", ");
        }
        placeholders.push('?');
    }
    Ok(placeholders)
}

fn add_list(
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlBinding>,
    column: &str,
    values: &[&str],
) -> Result<(), SessionQueryError> {
    if values.is_empty() {
        clauses.push("0".to_owned());
        return Ok(());
    }
    let placeholders = append_list_bindings(params, values)?;
    clauses.push(format!("{column} IN ({placeholders})"));
    Ok(())
}

fn add_nullable_list(
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlBinding>,
    column: &str,
    values: &[Option<&str>],
) -> Result<(), SessionQueryError> {
    if values.is_empty() {
        clauses.push("0".to_owned());
        return Ok(());
    }
    let concrete: Vec<&str> = values.iter().filter_map(|v| *v).collect();
    let has_null = values.iter().any(Option::is_none);
    let mut parts: Vec<String> = Vec::new();
    if !concrete.is_empty() {
        let placeholders = append_list_bindings(params, &concrete)?;
        parts.push(format!("{column} IN ({placeholders})"));
    }
    if has_null {
        parts.push(format!("{column} IS NULL"));
    }
    clauses.push(format!("({})", parts.join(" OR ")));
    Ok(())
}

fn add_range(
    clauses: &mut Vec<String>,
    params: &mut Vec<SqlBinding>,
    column: &str,
    filter_name: &str,
    range: SessionResultRange,
) -> Result<(), SessionQueryError> {
    range.validate(filter_name)?;
    if let Some(from) = range.from {
        let next = params.len().checked_add(1).ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "SQL binding count overflow",
                "harness-session-query::add_range (query.ts:397-411)",
                "reduce filter clauses",
            )
        })?;
        assert_portable_binding_count(next)?;
        clauses.push(format!("CAST({column} AS INTEGER) >= ?"));
        params.push(SqlBinding::Number(from));
    }
    if let Some(to) = range.to {
        let next = params.len().checked_add(1).ok_or_else(|| {
            SessionQueryError::new(
                SessionQueryErrorCode::SessionQueryInvalidFilter,
                "SQL binding count overflow",
                "harness-session-query::add_range (query.ts:397-411)",
                "reduce filter clauses",
            )
        })?;
        assert_portable_binding_count(next)?;
        clauses.push(format!("CAST({column} AS INTEGER) <= ?"));
        params.push(SqlBinding::Number(to));
    }
    Ok(())
}

/// Compile logical-session predicates into a parameterized SQLite `WHERE` fragment
/// (`query.ts:144-184`).
pub fn build_session_where(filters: &[SessionResultFilter]) -> Result<SqlWhere, SessionQueryError> {
    validate_session_filters(filters)?;
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<SqlBinding> = Vec::new();
    for filter in filters {
        match filter {
            SessionResultFilter::Id(values) => {
                let refs: Vec<&str> = values.iter().map(SessionId::as_str).collect();
                add_list(&mut clauses, &mut params, "session_id", &refs)?;
            }
            SessionResultFilter::Cwd(values) => {
                let refs: Vec<Option<&str>> = values.iter().map(|v| v.as_deref()).collect();
                add_nullable_list(&mut clauses, &mut params, "cwd", &refs)?;
            }
            SessionResultFilter::CreatedAt(range) => {
                add_range(&mut clauses, &mut params, "created_at", "created-at", *range)?;
            }
            SessionResultFilter::Parent(values) => {
                let refs: Vec<Option<&str>> = values
                    .iter()
                    .map(|v| v.as_ref().map(SessionId::as_str))
                    .collect();
                add_nullable_list(&mut clauses, &mut params, "parent_session", &refs)?;
            }
            SessionResultFilter::Availability(values) => {
                let mut seen_live = false;
                let mut seen_persisted = false;
                for v in values {
                    match v {
                        SessionAvailability::Live => seen_live = true,
                        SessionAvailability::Persisted => seen_persisted = true,
                    }
                }
                match (seen_live, seen_persisted) {
                    (false, false) => clauses.push("0".to_owned()),
                    (true, false) => clauses.push("live = 1".to_owned()),
                    (false, true) => clauses.push("persisted = 1".to_owned()),
                    (true, true) => {}
                }
            }
        }
    }
    assert_fts5_outer_predicate_count(clauses.len())?;
    let predicate_count = clauses.len();
    Ok(SqlWhere {
        sql: clauses.join(" AND "),
        params,
        predicate_count,
    })
}

/// Compile event metadata predicates into a parameterized SQLite `WHERE` fragment
/// (`query.ts:191-210`).
pub fn build_event_where(
    filters: &[SessionEventMetadataFilter],
) -> Result<SqlWhere, SessionQueryError> {
    validate_event_metadata_filters(filters)?;
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<SqlBinding> = Vec::new();
    for filter in filters {
        match filter {
            SessionEventMetadataFilter::Seq(range) => {
                add_range(&mut clauses, &mut params, "seq", "seq", *range)?;
            }
            SessionEventMetadataFilter::Time(range) => {
                add_range(&mut clauses, &mut params, "time", "time", *range)?;
            }
            SessionEventMetadataFilter::Type(values) => {
                let refs: Vec<&str> = values.iter().map(String::as_str).collect();
                add_list(&mut clauses, &mut params, "type", &refs)?;
            }
            SessionEventMetadataFilter::Surface(values) => {
                let refs: Vec<&str> = values.iter().map(|s| s.as_str()).collect();
                add_list(&mut clauses, &mut params, "surface", &refs)?;
            }
        }
    }
    assert_fts5_outer_predicate_count(clauses.len())?;
    let predicate_count = clauses.len();
    Ok(SqlWhere {
        sql: clauses.join(" AND "),
        params,
        predicate_count,
    })
}

/// Normalized cross-session search request (`query.ts:66-72`).
///
/// `Debug` redacts `query` to byte length.
#[derive(Clone, PartialEq)]
pub struct NormalizedSessionRequest {
    /// Normalized FTS query string (redacted in `Debug`).
    pub query: String,
    /// Validated logical-session filter clauses.
    pub session_filters: Vec<SessionResultFilter>,
    /// Validated event metadata filter clauses.
    pub event_filters: Vec<SessionEventMetadataFilter>,
    /// Normalized page size.
    pub limit: i64,
    /// Optional continuation cursor.
    pub cursor: Option<SessionSearchCursor>,
}

impl fmt::Debug for NormalizedSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedSessionRequest")
            .field("query_len", &self.query.len())
            .field("session_filters_len", &self.session_filters.len())
            .field("event_filters_len", &self.event_filters.len())
            .field("limit", &self.limit)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// Normalized within-session event search request (`query.ts:74-80`).
///
/// `Debug` redacts `query` to byte length.
#[derive(Clone, PartialEq)]
pub struct NormalizedEventRequest {
    /// Target session id.
    pub session_id: SessionId,
    /// Normalized FTS query string (redacted in `Debug`).
    pub query: String,
    /// Validated event metadata filter clauses.
    pub filters: Vec<SessionEventMetadataFilter>,
    /// Normalized page size.
    pub limit: i64,
    /// Optional continuation cursor.
    pub cursor: Option<SessionSearchCursor>,
}

impl fmt::Debug for NormalizedEventRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NormalizedEventRequest")
            .field("session_id", &self.session_id)
            .field("query_len", &self.query.len())
            .field("filters_len", &self.filters.len())
            .field("limit", &self.limit)
            .field("cursor", &self.cursor)
            .finish()
    }
}

/// Validate and canonicalize a cross-session search request (`query.ts:98-112`).
pub fn normalize_session_request(
    query: &str,
    session_filters: &[SessionResultFilter],
    event_filters: &[SessionEventMetadataFilter],
    limit: Option<i64>,
    cursor: Option<SessionSearchCursor>,
    limits: QueryLimits,
) -> Result<NormalizedSessionRequest, SessionQueryError> {
    validate_session_filters(session_filters)?;
    validate_event_metadata_filters(event_filters)?;
    Ok(NormalizedSessionRequest {
        query: normalize_query(query)?,
        session_filters: session_filters.to_vec(),
        event_filters: event_filters.to_vec(),
        limit: normalize_limit(limit, limits)?,
        cursor,
    })
}

/// Validate and canonicalize a within-session search request (`query.ts:120-137`).
pub fn normalize_event_request(
    session_id: SessionId,
    query: &str,
    filters: &[SessionEventMetadataFilter],
    limit: Option<i64>,
    cursor: Option<SessionSearchCursor>,
    limits: QueryLimits,
) -> Result<NormalizedEventRequest, SessionQueryError> {
    validate_event_metadata_filters(filters)?;
    Ok(NormalizedEventRequest {
        session_id,
        query: normalize_query(query)?,
        filters: filters.to_vec(),
        limit: normalize_limit(limit, limits)?,
        cursor,
    })
}

/// Normalized search request union passed to [`request_fingerprint`] (`query.ts:235`).
#[derive(Debug, Clone, PartialEq)]
pub enum NormalizedSearchRequest<'a> {
    /// Cross-session search request (`scope: "sessions"`).
    Sessions(&'a NormalizedSessionRequest),
    /// Within-session search request (`scope: "events"`).
    Events(&'a NormalizedEventRequest),
}

fn push_json_opt_f64(
    out: &mut String,
    val: Option<f64>,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "fingerprint serialization exceeded byte limit",
            location,
            "reduce filter size",
        )
    };
    match val {
        None => push_checked_json(out, "null", max_bytes).map_err(map_err),
        Some(n) => {
            if !n.is_finite() {
                return Err(SessionQueryError::new(
                    SessionQueryErrorCode::SessionQueryInvalidFilter,
                    "range bound must be finite",
                    location,
                    "supply finite range bounds",
                ));
            }
            let rendered = if n == 0.0 {
                "0".to_owned()
            } else if n.fract() == 0.0 && n.abs() <= MAX_SAFE_INTEGER_I64 as f64 {
                (n as i64).to_string()
            } else {
                n.to_string()
            };
            push_checked_json(out, &rendered, max_bytes).map_err(map_err)
        }
    }
}

fn serialize_canonical_list_clause(
    kind: &str,
    mut values: Vec<Option<&str>>,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SessionQueryError> {
    values.sort();
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "fingerprint serialization exceeded byte limit",
            location,
            "reduce filter size",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "{\"kind\":", max_bytes).map_err(map_err)?;
    push_escaped_json(&mut out, kind, max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, ",\"values\":[", max_bytes).map_err(map_err)?;
    for (idx, item) in values.iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", max_bytes).map_err(map_err)?;
        }
        match item {
            None => push_checked_json(&mut out, "null", max_bytes).map_err(map_err)?,
            Some(s) => push_escaped_json(&mut out, s, max_bytes).map_err(map_err)?,
        }
    }
    push_checked_json(&mut out, "]}", max_bytes).map_err(map_err)?;
    Ok(out)
}

fn serialize_canonical_range_clause(
    kind: &str,
    range: SessionResultRange,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SessionQueryError> {
    range.validate(kind)?;
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "fingerprint serialization exceeded byte limit",
            location,
            "reduce filter size",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "{\"kind\":", max_bytes).map_err(map_err)?;
    push_escaped_json(&mut out, kind, max_bytes).map_err(map_err)?;
    push_checked_json(&mut out, ",\"from\":", max_bytes).map_err(map_err)?;
    push_json_opt_f64(&mut out, range.from, max_bytes, location)?;
    push_checked_json(&mut out, ",\"to\":", max_bytes).map_err(map_err)?;
    push_json_opt_f64(&mut out, range.to, max_bytes, location)?;
    push_checked_json(&mut out, "}", max_bytes).map_err(map_err)?;
    Ok(out)
}

fn canonical_session_filters_json(
    filters: &[SessionResultFilter],
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SessionQueryError> {
    validate_session_filters(filters)?;
    let mut clauses = Vec::with_capacity(filters.len());
    for filter in filters {
        let clause = match filter {
            SessionResultFilter::Id(v) => serialize_canonical_list_clause(
                "id",
                v.iter().map(|s| Some(s.as_str())).collect(),
                max_bytes,
                location,
            )?,
            SessionResultFilter::Cwd(v) => serialize_canonical_list_clause(
                "cwd",
                v.iter().map(|s| s.as_deref()).collect(),
                max_bytes,
                location,
            )?,
            SessionResultFilter::CreatedAt(r) => {
                serialize_canonical_range_clause("created-at", *r, max_bytes, location)?
            }
            SessionResultFilter::Parent(v) => serialize_canonical_list_clause(
                "parent",
                v.iter().map(|s| s.as_ref().map(SessionId::as_str)).collect(),
                max_bytes,
                location,
            )?,
            SessionResultFilter::Availability(v) => serialize_canonical_list_clause(
                "availability",
                v.iter().map(|a| Some(a.as_str())).collect(),
                max_bytes,
                location,
            )?,
        };
        clauses.push(clause);
    }
    clauses.sort();
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "fingerprint serialization exceeded byte limit",
            location,
            "reduce filter size",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "[", max_bytes).map_err(map_err)?;
    for (idx, c) in clauses.iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", max_bytes).map_err(map_err)?;
        }
        push_checked_json(&mut out, c, max_bytes).map_err(map_err)?;
    }
    push_checked_json(&mut out, "]", max_bytes).map_err(map_err)?;
    Ok(out)
}

fn canonical_event_filters_json(
    filters: &[SessionEventMetadataFilter],
    max_bytes: usize,
    location: &'static str,
) -> Result<String, SessionQueryError> {
    validate_event_metadata_filters(filters)?;
    let mut clauses = Vec::with_capacity(filters.len());
    for filter in filters {
        let clause = match filter {
            SessionEventMetadataFilter::Seq(r) => {
                serialize_canonical_range_clause("seq", *r, max_bytes, location)?
            }
            SessionEventMetadataFilter::Time(r) => {
                serialize_canonical_range_clause("time", *r, max_bytes, location)?
            }
            SessionEventMetadataFilter::Type(v) => serialize_canonical_list_clause(
                "type",
                v.iter().map(|s| Some(s.as_str())).collect(),
                max_bytes,
                location,
            )?,
            SessionEventMetadataFilter::Surface(v) => serialize_canonical_list_clause(
                "surface",
                v.iter().map(|s| Some(s.as_str())).collect(),
                max_bytes,
                location,
            )?,
        };
        clauses.push(clause);
    }
    clauses.sort();
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "fingerprint serialization exceeded byte limit",
            location,
            "reduce filter size",
        )
    };
    let mut out = String::new();
    push_checked_json(&mut out, "[", max_bytes).map_err(map_err)?;
    for (idx, c) in clauses.iter().enumerate() {
        if idx > 0 {
            push_checked_json(&mut out, ",", max_bytes).map_err(map_err)?;
        }
        push_checked_json(&mut out, c, max_bytes).map_err(map_err)?;
    }
    push_checked_json(&mut out, "]", max_bytes).map_err(map_err)?;
    Ok(out)
}

/// Build the deterministic normalized request JSON identity stored in opaque cursors
/// (`query.ts:235-252,421-440`).
pub fn request_fingerprint(request: NormalizedSearchRequest<'_>) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::request_fingerprint (query.ts:235-252)";
    let max_bytes = MAX_TEXT_BYTES;
    let map_err = |_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "request fingerprint exceeded byte limit",
            location,
            "reduce query or filter payload size",
        )
    };
    let mut out = String::new();
    match request {
        NormalizedSearchRequest::Events(req) => {
            let filters_json = canonical_event_filters_json(&req.filters, max_bytes, location)?;
            push_checked_json(&mut out, "{\"scope\":\"events\",\"sessionId\":", max_bytes)
                .map_err(map_err)?;
            push_escaped_json(&mut out, req.session_id.as_str(), max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"query\":", max_bytes).map_err(map_err)?;
            push_escaped_json(&mut out, &req.query, max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"filters\":", max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, &filters_json, max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"limit\":", max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, &req.limit.to_string(), max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, "}", max_bytes).map_err(map_err)?;
        }
        NormalizedSearchRequest::Sessions(req) => {
            let sf_json = canonical_session_filters_json(&req.session_filters, max_bytes, location)?;
            let ef_json = canonical_event_filters_json(&req.event_filters, max_bytes, location)?;
            push_checked_json(&mut out, "{\"scope\":\"sessions\",\"query\":", max_bytes)
                .map_err(map_err)?;
            push_escaped_json(&mut out, &req.query, max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"sessionFilters\":", max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, &sf_json, max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"eventFilters\":", max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, &ef_json, max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, ",\"limit\":", max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, &req.limit.to_string(), max_bytes).map_err(map_err)?;
            push_checked_json(&mut out, "}", max_bytes).map_err(map_err)?;
        }
    }
    Ok(out)
}

/// Build a whitespace-normalized plain-text excerpt no longer than `max_chars` Unicode
/// code points (`query.ts:260-303`).
pub fn make_snippet(marked_text: &str, max_chars: usize) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::make_snippet (query.ts:260-303)";
    if marked_text.len() > MAX_TEXT_BYTES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("marked snippet input exceeds {MAX_TEXT_BYTES}-byte limit"),
            location,
            "bound marked text size within MAX_TEXT_BYTES",
        ));
    }
    let mut characters: Vec<char> = Vec::new();
    let mut match_start: Option<usize> = None;
    for ch in marked_text.chars() {
        if ch == '\u{FDD0}' {
            if match_start.is_none() {
                match_start = Some(characters.len());
            }
            continue;
        }
        if ch == '\u{FDD1}' {
            continue;
        }
        if is_js_whitespace(ch) {
            if !characters.is_empty() && characters.last() != Some(&' ') {
                characters.push(' ');
            }
        } else {
            characters.push(ch);
        }
    }
    if characters.last() == Some(&' ') {
        characters.pop();
    }
    if max_chars == 0 {
        return Ok(String::new());
    }
    if characters.len() <= max_chars {
        return Ok(characters.into_iter().collect());
    }
    if max_chars == 1 {
        return Ok("\u{2026}".to_owned());
    }

    let matched_index = match_start.unwrap_or(0).min(characters.len().saturating_sub(1));
    let mut start = matched_index.saturating_sub(max_chars / 3);
    let prefix = if start > 0 { "\u{2026}" } else { "" };
    let prefix_chars = if start > 0 { 1usize } else { 0usize };
    let mut suffix = "\u{2026}";
    let mut suffix_chars = 1usize;
    let mut content_length = max_chars.saturating_sub(prefix_chars.saturating_add(suffix_chars));
    if content_length < 1 {
        start = matched_index;
        suffix = "";
        suffix_chars = 0;
        content_length = max_chars.saturating_sub(prefix_chars.saturating_add(suffix_chars));
    } else if matched_index >= start.saturating_add(content_length) {
        start = matched_index.saturating_sub(content_length).saturating_add(1);
    }
    let mut end = characters.len().min(start.saturating_add(content_length));
    if end == characters.len() {
        suffix = "";
        content_length = max_chars.saturating_sub(prefix_chars);
        start = end.saturating_sub(content_length);
    }
    end = characters.len().min(start.saturating_add(content_length));
    let mut out = String::new();
    out.push_str(prefix);
    for ch in &characters[start..end] {
        out.push(*ch);
    }
    out.push_str(suffix);
    Ok(out)
}

// ---------------------------------------------------------------------------
// SQLite schema constants & open validation decisions (`schema.ts`)
// ---------------------------------------------------------------------------

/// Supported SQLite journal modes for the derived session search index (`schema.ts:14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum JournalMode {
    /// `'wal'`
    #[default]
    Wal,
    /// `'delete'`
    Delete,
    /// `'truncate'`
    Truncate,
    /// `'persist'`
    Persist,
}

impl JournalMode {
    /// All 4 supported journal modes in upstream order (`schema.ts:14`).
    pub const ALL: [Self; 4] = [Self::Wal, Self::Delete, Self::Truncate, Self::Persist];

    /// Stable lowercase wire string (`schema.ts:14`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wal => "wal",
            Self::Delete => "delete",
            Self::Truncate => "truncate",
            Self::Persist => "persist",
        }
    }

    /// Uppercase `PRAGMA journal_mode` value (`schema.ts:66`).
    pub const fn pragma_value(self) -> &'static str {
        match self {
            Self::Wal => "WAL",
            Self::Delete => "DELETE",
            Self::Truncate => "TRUNCATE",
            Self::Persist => "PERSIST",
        }
    }

    /// Complete `PRAGMA journal_mode = <MODE>` SQL statement (`schema.ts:66`).
    pub const fn pragma_sql(self) -> &'static str {
        match self {
            Self::Wal => "PRAGMA journal_mode = WAL",
            Self::Delete => "PRAGMA journal_mode = DELETE",
            Self::Truncate => "PRAGMA journal_mode = TRUNCATE",
            Self::Persist => "PRAGMA journal_mode = PERSIST",
        }
    }

    /// Parse one lowercase wire journal mode string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "wal" => Some(Self::Wal),
            "delete" => Some(Self::Delete),
            "truncate" => Some(Self::Truncate),
            "persist" => Some(Self::Persist),
            _ => None,
        }
    }
}

impl fmt::Display for JournalMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for JournalMode {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "one of wal, delete, truncate, persist",
                format!("raw_len={}", s.len()),
                "harness-session-query::JournalMode::from_str (schema.ts:14)",
                "use wal, delete, truncate, or persist",
            )
        })
    }
}

/// Open-time schema validation decision for the derived SQLite search database
/// (`schema.ts:53-70,83-98`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchDatabaseOpenDecision {
    /// Fresh database (`application_id == 0`, no user tables): initialize schema.
    InitializeFresh,
    /// Recognized derived database at [`SESSION_QUERY_SQLITE_SCHEMA_VERSION`]: accept as-is.
    AcceptExisting,
    /// Recognized derived database at another schema version: drop listed user tables and rebuild.
    ResetDerived {
        /// Recognized tables to drop before re-creating the schema.
        tables_to_drop: Vec<String>,
    },
    /// Database belongs to another application (`application_id` neither 0 nor DSHQ).
    RejectForeignApplication {
        /// Observed non-zero foreign application id.
        application_id: u32,
    },
    /// Database has `application_id == 0` but contains existing user tables.
    RejectUnrecognizedNonEmpty {
        /// Count of existing user tables.
        table_count: usize,
    },
    /// Database has matching application id but contains unrecognized user tables.
    RejectUnknownUserTables {
        /// Unrecognized table names.
        unknown_tables: Vec<String>,
    },
}

/// Evaluate SQLite `application_id`, `user_version`, and user table names before mutating
/// the database (`schema.ts:51-91`).
pub fn decide_search_database_open(
    application_id: u32,
    user_version: i64,
    user_tables: &[String],
) -> Result<SearchDatabaseOpenDecision, SessionQueryError> {
    let location = "harness-session-query::decide_search_database_open (schema.ts:51-91)";
    if user_tables.len() > MAX_USER_TABLES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryIndexFailed,
            format!("user table list exceeds {MAX_USER_TABLES} limit"),
            location,
            "inspect database tables before opening as derived search index",
        ));
    }
    if application_id != 0 && application_id != SESSION_QUERY_SQLITE_APPLICATION_ID {
        return Ok(SearchDatabaseOpenDecision::RejectForeignApplication { application_id });
    }
    if application_id == 0 && !user_tables.is_empty() {
        return Ok(SearchDatabaseOpenDecision::RejectUnrecognizedNonEmpty {
            table_count: user_tables.len(),
        });
    }
    if application_id == SESSION_QUERY_SQLITE_APPLICATION_ID {
        let unknown: Vec<String> = user_tables
            .iter()
            .filter(|name| !DERIVED_USER_TABLES.contains(&name.as_str()))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            return Ok(SearchDatabaseOpenDecision::RejectUnknownUserTables {
                unknown_tables: unknown,
            });
        }
        if user_version != i64::from(SESSION_QUERY_SQLITE_SCHEMA_VERSION) {
            return Ok(SearchDatabaseOpenDecision::ResetDerived {
                tables_to_drop: user_tables.to_vec(),
            });
        }
        return Ok(SearchDatabaseOpenDecision::AcceptExisting);
    }
    Ok(SearchDatabaseOpenDecision::InitializeFresh)
}

/// Quote a SQLite identifier by doubling internal `"` (`schema.ts:171-173`).
pub fn quote_identifier(value: &str) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::quote_identifier (schema.ts:171-173)";
    if value.len() > MAX_IDENTIFIER_BYTES {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryIndexFailed,
            format!("SQLite identifier exceeds {MAX_IDENTIFIER_BYTES}-byte limit"),
            location,
            "bound SQLite identifier length within MAX_IDENTIFIER_BYTES",
        ));
    }
    let mut out = String::with_capacity(value.len().saturating_add(2));
    out.push('"');
    for ch in value.chars() {
        if ch == '"' {
            out.push_str("\"\"");
        } else {
            out.push(ch);
        }
    }
    out.push('"');
    Ok(out)
}

// ---------------------------------------------------------------------------
// tool-session-list resolvePage, sorting, slicing (`tool-session-list/src/list.ts`)
// ---------------------------------------------------------------------------

/// Optional model pagination arguments (`list.ts:12-15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PageInput {
    /// Requested page size (defaults to 20, max 100).
    pub limit: Option<i64>,
    /// Requested starting index (defaults to 0, non-negative safe integer).
    pub offset: Option<i64>,
}

/// Validated pagination parameters (`list.ts:48-58`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPage {
    /// Validated limit in `1..=MAX_PAGE_LIMIT`.
    pub limit: usize,
    /// Validated non-negative offset.
    pub offset: usize,
}

/// Resolve and validate model pagination arguments (`list.ts:48-58`).
pub fn resolve_page(input: PageInput) -> Result<ResolvedPage, SessionQueryError> {
    let location = "harness-session-query::resolve_page (tool-session-list/src/list.ts:48-58)";
    let limit_i64 = input.limit.unwrap_or(DEFAULT_PAGE_LIMIT as i64);
    let offset_i64 = input.offset.unwrap_or(0);
    if !(1..=(MAX_PAGE_LIMIT as i64)).contains(&limit_i64) {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("limit must be an integer from 1 to {MAX_PAGE_LIMIT}"),
            location,
            "supply a limit in 1..=100",
        ));
    }
    if !(0..=MAX_SAFE_INTEGER_I64).contains(&offset_i64) {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "offset must be a non-negative safe integer",
            location,
            "supply a non-negative safe integer offset",
        ));
    }
    let offset = usize::try_from(offset_i64).map_err(|_| {
        SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            "offset exceeds platform usize range",
            location,
            "supply a smaller non-negative offset",
        )
    })?;
    Ok(ResolvedPage {
        limit: limit_i64 as usize,
        offset,
    })
}

/// One candidate Session row for pure sorting and pagination (`list.ts:104-123`).
///
/// `Debug` redacts `title` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionListEntry {
    /// Session identifier.
    pub session_id: SessionId,
    /// Optional folded title (redacted in `Debug`).
    pub title: Option<String>,
    /// Creation time in Unix epoch milliseconds.
    pub created_at: i64,
    /// Latest human prompt time in Unix epoch milliseconds, if any.
    pub last_prompt_at: Option<i64>,
    /// Optional product classification (`subagent` rows are excluded).
    pub origin: Option<SessionOrigin>,
    /// Whether this session is archived.
    pub archived: bool,
}

impl SessionListEntry {
    /// Activity timestamp used for ordering: `max(created_at, last_prompt_at.unwrap_or(0))`
    /// (`list.ts:115`).
    pub fn updated_at(&self) -> i64 {
        self.created_at.max(self.last_prompt_at.unwrap_or(0))
    }
}

impl fmt::Debug for SessionListEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionListEntry")
            .field("session_id", &self.session_id)
            .field("title_len", &self.title.as_ref().map(String::len))
            .field("created_at", &self.created_at)
            .field("last_prompt_at", &self.last_prompt_at)
            .field("origin", &self.origin)
            .field("archived", &self.archived)
            .finish()
    }
}

/// Filter (excluding `subagent`, matching `archived`), sort by `updated_at DESC` then
/// `session_id ASC`, and slice one validated page (`list.ts:104-123`).
pub fn select_session_list_page(
    entries: &[SessionListEntry],
    archived: bool,
    page: ResolvedPage,
) -> Result<Vec<SessionListEntry>, SessionQueryError> {
    if entries.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("session list entries exceed {MAX_ITEMS_PER_CALL} limit"),
            "harness-session-query::select_session_list_page (tool-session-list/src/list.ts:104-123)",
            "bound entry slice within MAX_ITEMS_PER_CALL",
        ));
    }
    let mut filtered: Vec<SessionListEntry> = entries
        .iter()
        .filter(|e| e.origin != Some(SessionOrigin::Subagent) && e.archived == archived)
        .cloned()
        .collect();
    filtered.sort_by(|left, right| {
        right
            .updated_at()
            .cmp(&left.updated_at())
            .then_with(|| left.session_id.as_str().cmp(right.session_id.as_str()))
    });
    if page.offset >= filtered.len() {
        return Ok(Vec::new());
    }
    let end = page
        .offset
        .saturating_add(page.limit)
        .min(filtered.len());
    Ok(filtered[page.offset..end].to_vec())
}

// ---------------------------------------------------------------------------
// session-log-export Markdown helpers & formatSessionMarkdown (`markdown.ts`)
// ---------------------------------------------------------------------------

/// Normalize a session title to a single line, falling back to [`UNTITLED_SESSION_MARKDOWN_TITLE`]
/// (`markdown.ts:95-98`).
pub fn normalized_title(title: Option<&str>) -> String {
    let Some(raw) = title else {
        return UNTITLED_SESSION_MARKDOWN_TITLE.to_owned();
    };
    let collapsed = normalize_newlines(raw).replace('\n', " ");
    let trimmed = collapsed.trim_matches(is_js_whitespace);
    if trimmed.is_empty() {
        UNTITLED_SESSION_MARKDOWN_TITLE.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn normalize_newlines(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Render text as a Markdown blockquote (`markdown.ts:233-236`).
pub fn quote_markdown(text: &str) -> String {
    let normalized = normalize_newlines(text);
    let stripped = normalized.trim_end_matches('\n');
    stripped
        .split('\n')
        .map(|line| {
            if line.is_empty() {
                ">".to_owned()
            } else {
                format!("> {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Normalize an attachment label name, falling back to `"attachment"` (`markdown.ts:246-249`).
pub fn label_name(name: Option<&str>) -> String {
    let Some(raw) = name else {
        return "attachment".to_owned();
    };
    let mut collapsed = String::with_capacity(raw.len());
    let mut in_ws = false;
    for ch in raw.chars() {
        if is_js_whitespace(ch) {
            if !in_ws {
                collapsed.push(' ');
                in_ws = true;
            }
        } else {
            in_ws = false;
            if ch == ']' {
                collapsed.push_str("\\]");
            } else {
                collapsed.push(ch);
            }
        }
    }
    let trimmed = collapsed.trim_matches(is_js_whitespace);
    if trimmed.is_empty() {
        "attachment".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Format an image attachment Markdown label (`markdown.ts:238-240`).
pub fn image_label(attachment: &ImageAttachmentRef) -> String {
    format!(
        "[Image: {} ({}\u{00D7}{}, {} bytes)]",
        label_name(attachment.name.as_deref()),
        attachment.width,
        attachment.height,
        attachment.bytes
    )
}

/// Format a file attachment Markdown label (`markdown.ts:242-244`).
pub fn file_label(attachment: &FileAttachmentRef) -> String {
    format!(
        "[File: {} ({} bytes)]",
        label_name(attachment.name.as_deref()),
        attachment.bytes
    )
}

fn write_pretty_json(
    value: &JsonValue,
    indent: usize,
    max_bytes: usize,
    out: &mut String,
) -> Result<(), ()> {
    match value {
        JsonValue::Null => push_checked_json(out, "null", max_bytes).map_err(|_| ()),
        JsonValue::Bool(true) => push_checked_json(out, "true", max_bytes).map_err(|_| ()),
        JsonValue::Bool(false) => push_checked_json(out, "false", max_bytes).map_err(|_| ()),
        JsonValue::Int(n) => push_checked_json(out, &n.to_string(), max_bytes).map_err(|_| ()),
        JsonValue::Float(v) => {
            if !v.is_finite() {
                return Err(());
            }
            push_checked_json(out, &v.to_string(), max_bytes).map_err(|_| ())
        }
        JsonValue::String(s) => push_escaped_json(out, s, max_bytes).map_err(|_| ()),
        JsonValue::Array(items) => {
            if items.is_empty() {
                return push_checked_json(out, "[]", max_bytes).map_err(|_| ());
            }
            let next_indent = indent.checked_add(2).ok_or(())?;
            let pad = " ".repeat(next_indent);
            let close_pad = " ".repeat(indent);
            push_checked_json(out, "[\n", max_bytes).map_err(|_| ())?;
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    push_checked_json(out, ",\n", max_bytes).map_err(|_| ())?;
                }
                push_checked_json(out, &pad, max_bytes).map_err(|_| ())?;
                write_pretty_json(item, next_indent, max_bytes, out)?;
            }
            push_checked_json(out, "\n", max_bytes).map_err(|_| ())?;
            push_checked_json(out, &close_pad, max_bytes).map_err(|_| ())?;
            push_checked_json(out, "]", max_bytes).map_err(|_| ())
        }
        JsonValue::Object(map) => {
            if map.is_empty() {
                return push_checked_json(out, "{}", max_bytes).map_err(|_| ());
            }
            let next_indent = indent.checked_add(2).ok_or(())?;
            let pad = " ".repeat(next_indent);
            let close_pad = " ".repeat(indent);
            push_checked_json(out, "{\n", max_bytes).map_err(|_| ())?;
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    push_checked_json(out, ",\n", max_bytes).map_err(|_| ())?;
                }
                push_checked_json(out, &pad, max_bytes).map_err(|_| ())?;
                push_escaped_json(out, k, max_bytes).map_err(|_| ())?;
                push_checked_json(out, ": ", max_bytes).map_err(|_| ())?;
                write_pretty_json(v, next_indent, max_bytes, out)?;
            }
            push_checked_json(out, "\n", max_bytes).map_err(|_| ())?;
            push_checked_json(out, &close_pad, max_bytes).map_err(|_| ())?;
            push_checked_json(out, "}", max_bytes).map_err(|_| ())
        }
    }
}

/// Bounded JSON pretty-print for tool call arguments, falling back to raw text on parse
/// or limit failure (`markdown.ts:251-259`).
pub fn json_arguments(arguments_text: &str, limits: JsonLimits) -> String {
    let Ok(parsed) = parse_json_with_limits(arguments_text, limits) else {
        return arguments_text.to_owned();
    };
    let mut out = String::new();
    let max_out = limits.max_bytes.saturating_mul(2).max(limits.max_bytes);
    if write_pretty_json(&parsed, 0, max_out, &mut out).is_ok() {
        out
    } else {
        arguments_text.to_owned()
    }
}

/// Wrap text in a backtick fence strictly longer than any internal backtick run
/// (`max(3, longest + 1)`) (`markdown.ts:261-267`).
pub fn fenced_code_block(text: &str, language: &str, trim_trailing: bool) -> String {
    let content = if trim_trailing {
        text.trim_end_matches('\n')
    } else {
        text
    };
    let mut longest = 0usize;
    let mut current = 0usize;
    for ch in content.chars() {
        if ch == '`' {
            current = current.saturating_add(1);
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    let fence_len = 3usize.max(longest.saturating_add(1));
    let fence = "`".repeat(fence_len);
    format!("{fence}{language}\n{content}\n{fence}")
}

/// Remove only blank leading and trailing lines while preserving first/last content line
/// indentation and interior blank lines (`markdown.ts:285-291`).
pub fn trim_blank_edge_lines(text: &str) -> String {
    let normalized = normalize_newlines(text);
    let lines: Vec<&str> = normalized.split('\n').collect();
    let mut start = 0usize;
    let mut end = lines.len();
    while start < end && lines[start].trim_matches(is_js_whitespace).is_empty() {
        start += 1;
    }
    while end > start && lines[end - 1].trim_matches(is_js_whitespace).is_empty() {
        end -= 1;
    }
    lines[start..end].join("\n")
}

#[derive(Clone, Copy)]
struct Fence {
    character: char,
    length: usize,
}

struct ScannedLine {
    text: String,
    code: bool,
}

struct MarkdownScan {
    lines: Vec<ScannedLine>,
    open_fence: Option<Fence>,
}

fn opening_fence(line: &str) -> Option<Fence> {
    let mut leading_spaces = 0usize;
    let mut rest = line;
    while let Some(r) = rest.strip_prefix(' ') {
        leading_spaces += 1;
        if leading_spaces > 3 {
            return None;
        }
        rest = r;
    }
    let first = rest.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let marker_len = rest.chars().take_while(|&c| c == first).count();
    if marker_len < 3 {
        return None;
    }
    let info = &rest[marker_len..];
    if first == '`' && info.contains('`') {
        return None;
    }
    Some(Fence {
        character: first,
        length: marker_len,
    })
}

fn closes_fence(line: &str, fence: Fence) -> bool {
    let mut leading_spaces = 0usize;
    let mut rest = line;
    while let Some(r) = rest.strip_prefix(' ') {
        leading_spaces += 1;
        if leading_spaces > 3 {
            return false;
        }
        rest = r;
    }
    let count = rest.chars().take_while(|&c| c == fence.character).count();
    if count < fence.length {
        return false;
    }
    rest[count..].chars().all(is_js_whitespace)
}

fn scan_markdown(markdown: &str) -> MarkdownScan {
    let normalized = normalize_newlines(markdown);
    let mut scanned = Vec::new();
    let mut fence: Option<Fence> = None;
    let mut indented = false;
    for line in normalized.split('\n') {
        if let Some(open) = fence {
            scanned.push(ScannedLine {
                text: line.to_owned(),
                code: true,
            });
            if closes_fence(line, open) {
                fence = None;
            }
            continue;
        }
        if let Some(opening) = opening_fence(line) {
            fence = Some(opening);
            indented = false;
            scanned.push(ScannedLine {
                text: line.to_owned(),
                code: true,
            });
            continue;
        }
        if line.starts_with("    ") || line.starts_with('\t') {
            indented = true;
            scanned.push(ScannedLine {
                text: line.to_owned(),
                code: true,
            });
            continue;
        }
        let is_blank = line.trim_matches(is_js_whitespace).is_empty();
        scanned.push(ScannedLine {
            text: line.to_owned(),
            code: indented && is_blank,
        });
        if !is_blank {
            indented = false;
        }
    }
    MarkdownScan {
        lines: scanned,
        open_fence: fence,
    }
}

/// Close an unfinished fenced code block so trailing Markdown structure cannot be swallowed
/// (`markdown.ts:346-351`).
pub fn close_unfinished_fence(markdown: &str) -> String {
    let scan = scan_markdown(markdown);
    let Some(open) = scan.open_fence else {
        return markdown.to_owned();
    };
    let content = markdown.trim_end_matches('\n');
    let closing: String = std::iter::repeat_n(open.character, open.length).collect();
    format!("{content}\n{closing}")
}

/// Escape `<details`, `</details`, `<summary`, `</summary` tags (case-insensitive)
/// (`markdown.ts:365-367`).
pub fn escape_wrapper_tags(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut idx = 0usize;
    while idx < text.len() {
        let rest = &text[idx..];
        if rest.starts_with('<') && matches_wrapper_tag_after_lt(&rest[1..]) {
            out.push_str("&lt;");
            idx += 1;
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            out.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn matches_wrapper_tag_after_lt(after_lt: &str) -> bool {
    let rest = after_lt.strip_prefix('/').unwrap_or(after_lt);
    for tag in ["details", "summary"] {
        if rest.len() > tag.len() && rest.is_char_boundary(tag.len()) {
            let (prefix, tail) = rest.split_at(tag.len());
            if prefix.eq_ignore_ascii_case(tag) {
                if let Some(next_ch) = tail.chars().next() {
                    if is_js_whitespace(next_ch) || next_ch == '/' || next_ch == '>' {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Escape wrapper tags outside fenced and indented code blocks (`markdown.ts:357-363`).
pub fn escape_wrapper_tags_outside_fences(markdown: &str) -> String {
    scan_markdown(markdown)
        .lines
        .into_iter()
        .map(|line| {
            if line.code {
                line.text
            } else {
                escape_wrapper_tags(&line.text)
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

struct MdToolResult {
    text: String,
    is_error: bool,
    reason: Option<String>,
}

struct MdToolEntry {
    name: String,
    arguments: String,
    result: Option<MdToolResult>,
}

enum MdTurnSegment {
    User { text: String },
    Assistant { text: String, tool_calls: bool },
    Tool(MdToolEntry),
}

struct MdTurn {
    segments: Vec<MdTurnSegment>,
    calls: HashMap<String, usize>,
}

fn visible_content(blocks: &[SessionContentBlock]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        match block {
            SessionContentBlock::Text(text) => {
                if !text.is_empty() {
                    parts.push(text.clone());
                }
            }
            SessionContentBlock::Image(img) => parts.push(image_label(img)),
            SessionContentBlock::File(file) => parts.push(file_label(file)),
            SessionContentBlock::Reasoning(_)
            | SessionContentBlock::ToolCall { .. }
            | SessionContentBlock::Unknown => {}
        }
    }
    parts.join("\n\n")
}

fn render_turn_entry(seg: &MdTurnSegment) -> Option<String> {
    match seg {
        MdTurnSegment::User { .. } => None,
        MdTurnSegment::Assistant { text, .. } => {
            let rendered =
                escape_wrapper_tags_outside_fences(&close_unfinished_fence(&trim_blank_edge_lines(text)));
            Some(format!("**Assistant**\n\n{rendered}"))
        }
        MdTurnSegment::Tool(tool) => {
            let heading = format!("**Tool: `{}`**", escape_wrapper_tags(&tool.name));
            let args_text = if tool.arguments.is_empty() {
                "(no arguments)".to_owned()
            } else {
                fenced_code_block(&json_arguments(&tool.arguments, JsonLimits::default()), "json", true)
            };
            let result_heading = if tool.result.as_ref().is_some_and(|r| r.is_error) {
                "**Result (error)**"
            } else {
                "**Result**"
            };
            let result_body = match &tool.result {
                None => "(no result recorded)".to_owned(),
                Some(res) => {
                    if let Some(reason) = res.reason.as_deref().filter(|r| !r.is_empty()) {
                        let mut body = format!("Error: {}", escape_wrapper_tags(reason));
                        if !res.text.is_empty() {
                            body.push_str("\n\n");
                            body.push_str(&fenced_code_block(&res.text, "", true));
                        }
                        body
                    } else if res.text.is_empty() {
                        "(no output)".to_owned()
                    } else {
                        fenced_code_block(&res.text, "", true)
                    }
                }
            };
            Some(format!(
                "{heading}\n\n{args_text}\n\n{result_heading}\n\n{result_body}"
            ))
        }
    }
}

fn collapsible_section(entries: &[&MdTurnSegment]) -> String {
    let summary = if entries.len() == 1 {
        "1 previous message".to_owned()
    } else {
        format!("{} previous messages", entries.len())
    };
    let body = entries
        .iter()
        .filter_map(|e| render_turn_entry(e))
        .collect::<Vec<_>>()
        .join("\n\n");
    format!("<details><summary>{summary}</summary>\n\n{body}\n\n</details>")
}

/// Render one complete committed Session log snapshot as Markdown (`markdown.ts:62-93`).
pub fn format_session_markdown(
    events: &[SessionEventInput],
    source_path: Option<&str>,
) -> Result<String, SessionQueryError> {
    let location = "harness-session-query::format_session_markdown (markdown.ts:62-93)";
    if events.len() > MAX_ITEMS_PER_CALL {
        return Err(SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidLimit,
            format!("event count exceeds {MAX_ITEMS_PER_CALL} limit"),
            location,
            "bound event count within MAX_ITEMS_PER_CALL",
        ));
    }

    let latest_title = events.iter().rev().find_map(|event| match &event.payload {
        SessionEventPayload::SessionTitle { title } => Some(title.as_str()),
        _ => None,
    });

    let mut sections: Vec<String> = vec![format!("# {}", normalized_title(latest_title))];
    if let Some(path) = source_path.filter(|p| !p.is_empty()) {
        sections.push(format!(
            "Session file:\n\n{}",
            fenced_code_block(path, "text", false)
        ));
    }

    let mut turns: Vec<MdTurn> = Vec::new();
    let mut current_idx: Option<usize> = None;

    for event in events {
        match &event.payload {
            SessionEventPayload::TurnStart => {
                turns.push(MdTurn {
                    segments: Vec::new(),
                    calls: HashMap::new(),
                });
                current_idx = Some(turns.len() - 1);
            }
            SessionEventPayload::TurnEnd { .. } => {
                current_idx = None;
            }
            SessionEventPayload::UserMessage {
                source_kind,
                content,
            } => {
                if event.surface_op != SurfaceOp::Append
                    || *source_kind != UserMessageSourceKind::User
                {
                    continue;
                }
                let text = visible_content(content);
                if !text.is_empty() {
                    let idx = match current_idx {
                        Some(i) => i,
                        None => {
                            turns.push(MdTurn {
                                segments: Vec::new(),
                                calls: HashMap::new(),
                            });
                            let i = turns.len() - 1;
                            current_idx = Some(i);
                            i
                        }
                    };
                    turns[idx].segments.push(MdTurnSegment::User { text });
                }
            }
            SessionEventPayload::AssistantMessage { content } => {
                if event.surface_op != SurfaceOp::Append {
                    continue;
                }
                let text = visible_content(content);
                let tool_calls = content
                    .iter()
                    .any(|b| matches!(b, SessionContentBlock::ToolCall { .. }));
                if !trim_blank_edge_lines(&text).is_empty() {
                    let idx = match current_idx {
                        Some(i) => i,
                        None => {
                            turns.push(MdTurn {
                                segments: Vec::new(),
                                calls: HashMap::new(),
                            });
                            let i = turns.len() - 1;
                            current_idx = Some(i);
                            i
                        }
                    };
                    turns[idx]
                        .segments
                        .push(MdTurnSegment::Assistant { text, tool_calls });
                }
            }
            SessionEventPayload::ToolCall {
                call_id,
                name,
                arguments,
            } => {
                let idx = match current_idx {
                    Some(i) => i,
                    None => {
                        turns.push(MdTurn {
                            segments: Vec::new(),
                            calls: HashMap::new(),
                        });
                        let i = turns.len() - 1;
                        current_idx = Some(i);
                        i
                    }
                };
                let seg_idx = turns[idx].segments.len();
                turns[idx].segments.push(MdTurnSegment::Tool(MdToolEntry {
                    name: name.clone(),
                    arguments: arguments.clone(),
                    result: None,
                }));
                turns[idx].calls.insert(call_id.clone(), seg_idx);
            }
            SessionEventPayload::ToolResult {
                tool_call_id,
                content,
                is_error,
                error,
            } => {
                if event.surface_op != SurfaceOp::Append {
                    continue;
                }
                let idx = match current_idx {
                    Some(i) => i,
                    None => {
                        turns.push(MdTurn {
                            segments: Vec::new(),
                            calls: HashMap::new(),
                        });
                        let i = turns.len() - 1;
                        current_idx = Some(i);
                        i
                    }
                };
                let result = MdToolResult {
                    text: visible_content(content),
                    is_error: *is_error,
                    reason: error.as_ref().and_then(|e| e.reason.clone()),
                };
                let seg_idx = if let Some(&existing) = turns[idx].calls.get(tool_call_id) {
                    existing
                } else {
                    let new_idx = turns[idx].segments.len();
                    turns[idx].segments.push(MdTurnSegment::Tool(MdToolEntry {
                        name: "unknown".to_owned(),
                        arguments: String::new(),
                        result: None,
                    }));
                    turns[idx].calls.insert(tool_call_id.clone(), new_idx);
                    new_idx
                };
                if let MdTurnSegment::Tool(ref mut entry) = turns[idx].segments[seg_idx] {
                    entry.result = Some(result);
                }
            }
            _ => {}
        }
    }

    for turn in turns.into_iter().filter(|t| !t.segments.is_empty()) {
        let final_idx = match turn.segments.last() {
            Some(MdTurnSegment::Assistant {
                tool_calls: false, ..
            }) => Some(turn.segments.len() - 1),
            _ => None,
        };
        let end = final_idx.unwrap_or(turn.segments.len());
        let mut pending: Vec<&MdTurnSegment> = Vec::new();
        for seg in &turn.segments[..end] {
            if let MdTurnSegment::User { text } = seg {
                if !pending.is_empty() {
                    sections.push(collapsible_section(&pending));
                    pending.clear();
                }
                sections.push(quote_markdown(text));
            } else {
                pending.push(seg);
            }
        }
        if !pending.is_empty() {
            sections.push(collapsible_section(&pending));
        }
        if let Some(fi) = final_idx {
            if let MdTurnSegment::Assistant { text, .. } = &turn.segments[fi] {
                let final_text = close_unfinished_fence(&trim_blank_edge_lines(text));
                if !final_text.is_empty() {
                    sections.push(final_text);
                }
            }
        }
    }

    let mut out = String::new();
    for (idx, section) in sections.iter().enumerate() {
        if idx > 0 {
            push_bounded(&mut out, "\n\n", MAX_MARKDOWN_BYTES, location)?;
        }
        push_bounded(&mut out, section, MAX_MARKDOWN_BYTES, location)?;
    }
    let trimmed_end_len = out.trim_end_matches(is_js_whitespace).len();
    out.truncate(trimmed_end_len);
    push_bounded(&mut out, "\n", MAX_MARKDOWN_BYTES, location)?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    fn sample_header(id: &str, created_at: i64, cwd: Option<&str>, parent: Option<&str>) -> SessionHeader {
        SessionHeader {
            id: sid(id),
            created_at,
            cwd: cwd.map(str::to_owned),
            parent_session: parent.map(sid),
            is_seeded: false,
            origin: None,
            delegation_depth: None,
        }
    }

    #[test]
    fn declared_caps_is_empty_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(SESSION_QUERY_READ_WINDOW_MAX, 50);
        assert_eq!(SESSION_QUERY_DEFAULT_PERSISTED_INSPECT_CONCURRENCY, 4);
        assert_eq!(SESSION_QUERY_DEFAULT_PREPARED_SESSION_CACHE_SIZE, 5);
        assert_eq!(SESSION_LIST_METADATA_KEY, "sessionListMetadata");
        assert_eq!(SESSION_LIST_METADATA_STATE_VERSION, 1);
        assert_eq!(SQLITE_PORTABLE_VARIABLE_LIMIT, 32_766);
        assert_eq!(SQLITE_FTS5_OUTER_PREDICATE_LIMIT, 14);
        assert_eq!(SQLITE_MAX_PAGE_LIMIT, MAX_SAFE_INTEGER_I64 - 1);
        assert_eq!(SESSION_QUERY_SQLITE_SCHEMA_VERSION, 8);
        assert_eq!(SESSION_QUERY_SQLITE_APPLICATION_ID, 0x4453_4851);
        assert_eq!(DEFAULT_PAGE_LIMIT, 20);
        assert_eq!(MAX_PAGE_LIMIT, 100);
        assert_eq!(SESSION_LOG_EXPORT_PATH, "/api/session.export");
        assert_eq!(SESSION_LOG_EXPORT_ROUTE, "api/session.export");
        assert_eq!(SESSION_MARKDOWN_EXPORT_PATH, "/api/session.markdown");
        assert_eq!(SESSION_MARKDOWN_EXPORT_ROUTE, "api/session.markdown");
    }

    #[test]
    fn vocabularies_roundtrip_all_variants() {
        assert_eq!(SessionQueryErrorCode::ALL.len(), 17);
        for c in SessionQueryErrorCode::ALL {
            assert_eq!(SessionQueryErrorCode::parse(c.as_str()), Some(c));
            assert_eq!(c.as_str().parse::<SessionQueryErrorCode>().unwrap(), c);
        }
        assert!(SessionQueryErrorCode::parse("NOPE").is_none());
        assert!("NOPE".parse::<SessionQueryErrorCode>().is_err());

        assert_eq!(SessionEventSurface::ALL.len(), 3);
        for s in SessionEventSurface::ALL {
            assert_eq!(s.as_str().parse::<SessionEventSurface>().unwrap(), s);
        }
        assert!("other".parse::<SessionEventSurface>().is_err());

        assert_eq!(SessionAvailability::ALL.len(), 2);
        for a in SessionAvailability::ALL {
            assert_eq!(a.as_str().parse::<SessionAvailability>().unwrap(), a);
        }

        assert_eq!(SessionFormatStatus::ALL.len(), 2);
        for f in SessionFormatStatus::ALL {
            assert_eq!(f.as_str().parse::<SessionFormatStatus>().unwrap(), f);
        }

        assert_eq!(JournalMode::ALL.len(), 4);
        for j in JournalMode::ALL {
            assert_eq!(j.as_str().parse::<JournalMode>().unwrap(), j);
        }
        assert!("memory".parse::<JournalMode>().is_err());
    }

    #[test]
    fn cursor_brand_enforces_bounds_and_redacts_debug() {
        assert_eq!(
            SessionSearchCursor::new("").unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidCursor
        );
        assert_eq!(
            SessionSearchCursor::new("x".repeat(MAX_CURSOR_BYTES + 1))
                .unwrap_err()
                .code,
            SessionQueryErrorCode::SessionQueryInvalidCursor
        );
        let cur = SessionSearchCursor::new("opaque-secret-cursor-123").unwrap();
        assert_eq!(cur.as_str(), "opaque-secret-cursor-123");
        let dbg = format!("{cur:?}");
        assert!(!dbg.contains("opaque-secret-cursor"));
        assert!(dbg.contains("24 bytes"));
    }

    #[test]
    fn session_and_event_filters_and_or_range_validation() {
        let records = vec![
            SessionRecord {
                header: sample_header("s1", 100, Some("/ws/a"), None),
                live: true,
                persisted: false,
                format_status: Some(SessionFormatStatus::Current),
            },
            SessionRecord {
                header: sample_header("s2", 200, None, Some("s1")),
                live: false,
                persisted: true,
                format_status: Some(SessionFormatStatus::MigrationRequired),
            },
        ];

        let res = filter_session_results(
            &records,
            &[
                SessionResultFilter::Cwd(vec![Some("/ws/a".into()), None]),
                SessionResultFilter::Availability(vec![SessionAvailability::Persisted]),
                SessionResultFilter::CreatedAt(SessionResultRange {
                    from: Some(150.0),
                    to: Some(250.0),
                }),
                SessionResultFilter::Parent(vec![Some(sid("s1"))]),
            ],
        )
        .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].header.id, sid("s2"));

        // Empty list matches nothing
        let empty = filter_session_results(&records, &[SessionResultFilter::Id(vec![])]).unwrap();
        assert!(empty.is_empty());

        // Non-finite and inverted ranges rejected
        for bad in [
            SessionResultRange {
                from: Some(f64::NAN),
                to: None,
            },
            SessionResultRange {
                from: None,
                to: Some(f64::INFINITY),
            },
            SessionResultRange {
                from: Some(10.0),
                to: Some(5.0),
            },
        ] {
            let err = filter_session_results(&records, &[SessionResultFilter::CreatedAt(bad)])
                .unwrap_err();
            assert_eq!(err.code, SessionQueryErrorCode::SessionQueryInvalidFilter);
        }
    }

    #[test]
    fn compile_session_text_filter_literal_case_insensitive_whitespace_flexible() {
        assert_eq!(
            compile_session_text_filter("   \t\n  ").unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidFilter
        );
        // Regex metacharacters treated literally
        let f = compile_session_text_filter("foo[0]+   BAR.*(baz)").unwrap();
        assert!(f.matches("xxFOO[0]+\n\t  bar.*(BAZ)yy"));
        assert!(!f.matches("foo0 barX(baz)"));
        assert!(!f.matches("foo[0]+bar.*(baz)")); // requires whitespace between tokens

        // Single token substring match + Unicode case folding
        let uni = compile_session_text_filter("Café").unwrap();
        assert!(uni.matches("visit café au lait"));

        // Multi-token middle word exact match
        let three = compile_session_text_filter("alpha beta gamma").unwrap();
        assert!(three.matches("xxALPHA\tbeta\ngammayy"));
        assert!(!three.matches("alpha betaX gamma"));
    }

    #[test]
    fn extraction_documents_and_list_metadata_fold() {
        let events = vec![
            SessionEventInput {
                seq: 0,
                time: 1000,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TurnStart,
            },
            SessionEventInput {
                seq: 1,
                time: 1010,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::UserMessage {
                    source_kind: UserMessageSourceKind::User,
                    content: vec![
                        SessionContentBlock::Text("  hello  ".into()),
                        SessionContentBlock::Reasoning("hidden thought".into()),
                        SessionContentBlock::Unknown,
                    ],
                },
            },
            SessionEventInput {
                seq: 2,
                time: 1020,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::ToolCall {
                    call_id: "c1".into(),
                    name: "read_file".into(),
                    arguments: "{\"path\":\"a.rs\"}".into(),
                },
            },
            SessionEventInput {
                seq: 3,
                time: 1030,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::ToolResult {
                    tool_call_id: "c1".into(),
                    content: vec![SessionContentBlock::Text("ok".into())],
                    is_error: true,
                    error: Some(ToolErrorInfo {
                        name: Some("FsErr".into()),
                        code: Some("ENOENT".into()),
                        reason: Some("missing".into()),
                    }),
                },
            },
            SessionEventInput {
                seq: 4,
                time: 1040,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TodoWrite {
                    todos: vec![TodoItem {
                        status: "pending".into(),
                        content: "write tests".into(),
                    }],
                },
            },
            SessionEventInput {
                seq: 5,
                time: 1050,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TurnEnd {
                    reason: TurnEndReason::Error {
                        message: "boom".into(),
                    },
                },
            },
            SessionEventInput {
                seq: 6,
                time: 1060,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TurnEnd {
                    reason: TurnEndReason::Completed,
                },
            },
        ];

        assert_eq!(extract_session_event_text(&events[0]).unwrap(), "");
        assert_eq!(extract_session_event_text(&events[1]).unwrap(), "hello");
        assert_eq!(
            extract_session_event_text(&events[2]).unwrap(),
            "read_file\n{\"path\":\"a.rs\"}"
        );
        assert_eq!(
            extract_session_event_text(&events[3]).unwrap(),
            "ok\nFsErr\nENOENT"
        );
        assert_eq!(
            extract_session_event_text(&events[4]).unwrap(),
            "pending\nwrite tests"
        );
        assert_eq!(
            extract_session_event_text(&events[5]).unwrap(),
            "error\nboom"
        );
        assert_eq!(extract_session_event_text(&events[6]).unwrap(), "");

        let mut surfaces = SurfaceClassification::default();
        surfaces.current.insert(1);
        surfaces.shadowed.insert(2);

        let records = build_session_event_records(&sid("s1"), &events, &surfaces).unwrap();
        assert_eq!(records.len(), 7);
        assert_eq!(records[0].surface, SessionEventSurface::LogOnly);
        assert_eq!(records[1].surface, SessionEventSurface::Current);
        assert_eq!(records[2].surface, SessionEventSurface::Shadowed);

        let docs = build_session_event_search_documents(&sid("s1"), &events, &surfaces).unwrap();
        assert_eq!(docs.len(), 5); // seq 0 and 6 omitted
        assert!(!format!("{:?}", docs[0]).contains("hello"));

        let filtered = filter_session_event_documents(
            &docs,
            &[
                SessionEventResultFilter::Surface(vec![SessionEventSurface::Current]),
                SessionEventResultFilter::Text("HELLO".into()),
            ],
        )
        .unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].seq, 1);

        let meta = fold_session_list_metadata(&events).unwrap();
        assert!(!meta.blank);
        assert_eq!(meta.last_prompt_at, Some(1010));

        // Blank session with non-user message stays blank & last_prompt_at None
        let empty_meta = fold_session_list_metadata(&[SessionEventInput {
            seq: 0,
            time: 500,
            surface_op: SurfaceOp::Append,
            payload: SessionEventPayload::UserMessage {
                source_kind: UserMessageSourceKind::Other("system".into()),
                content: vec![SessionContentBlock::Text("reminder".into())],
            },
        }])
        .unwrap();
        assert!(empty_meta.blank);
        assert_eq!(empty_meta.last_prompt_at, None);
    }

    #[test]
    fn assert_session_headers_compatible_checks_all_fields_and_default_depth() {
        let mut a = sample_header("s1", 100, Some("/repo"), None);
        let mut b = sample_header("s1", 100, Some("/repo"), None);
        b.delegation_depth = Some(0);
        assert_session_headers_compatible(&a, &b).unwrap();

        b.delegation_depth = Some(1);
        assert_eq!(
            assert_session_headers_compatible(&a, &b).unwrap_err().code,
            SessionQueryErrorCode::SessionQuerySourceConflict
        );

        a.is_seeded = true;
        b.delegation_depth = None;
        assert_eq!(
            assert_session_headers_compatible(&a, &b).unwrap_err().code,
            SessionQueryErrorCode::SessionQuerySourceConflict
        );
    }

    #[test]
    fn sqlite_query_normalization_quoting_and_limits() {
        assert_eq!(
            normalize_query("  hello\t\n  world  ").unwrap(),
            "hello world"
        );
        assert_eq!(
            normalize_query(&format!("a{FTS_HIGHLIGHT_START}b{FTS_HIGHLIGHT_END}c")).unwrap(),
            "a\u{FFFD}b\u{FFFD}c"
        );
        assert_eq!(
            normalize_query("   ").unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidQuery
        );
        assert_eq!(
            normalize_query("bad\0query").unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidQuery
        );
        assert_eq!(
            sanitize_fts_text(&format!("x\0y{FTS_HIGHLIGHT_START}z{FTS_HIGHLIGHT_END}")),
            "x\u{FFFD}y\u{FFFD}z\u{FFFD}"
        );
        assert_eq!(quote_fts_data("say \"hi\"").unwrap(), "\"say \"\"hi\"\"\"");

        let ql = QueryLimits {
            default_limit: 20,
            max_limit: 100,
        };
        assert_eq!(normalize_limit(None, ql).unwrap(), 20);
        assert_eq!(normalize_limit(Some(100), ql).unwrap(), 100);
        assert_eq!(
            normalize_limit(Some(0), ql).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidLimit
        );
        assert_eq!(
            normalize_limit(Some(101), ql).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidLimit
        );

        assert!(assert_portable_binding_count(SQLITE_PORTABLE_VARIABLE_LIMIT).is_ok());
        assert_eq!(
            assert_portable_binding_count(SQLITE_PORTABLE_VARIABLE_LIMIT + 1)
                .unwrap_err()
                .code,
            SessionQueryErrorCode::SessionQueryInvalidFilter
        );
        assert!(assert_fts5_outer_predicate_count(SQLITE_FTS5_OUTER_PREDICATE_LIMIT).is_ok());
        assert_eq!(
            assert_fts5_outer_predicate_count(SQLITE_FTS5_OUTER_PREDICATE_LIMIT + 1)
                .unwrap_err()
                .code,
            SessionQueryErrorCode::SessionQueryInvalidFilter
        );
    }

    #[test]
    fn sqlite_build_where_handles_empty_nullable_availability_dedup_and_ranges() {
        let sw = build_session_where(&[
            SessionResultFilter::Id(vec![sid("s1"), sid("s2")]),
            SessionResultFilter::Cwd(vec![Some("/a".into()), None]),
            SessionResultFilter::Availability(vec![
                SessionAvailability::Live,
                SessionAvailability::Live,
            ]),
            SessionResultFilter::Availability(vec![
                SessionAvailability::Live,
                SessionAvailability::Persisted,
            ]),
            SessionResultFilter::CreatedAt(SessionResultRange {
                from: Some(10.0),
                to: Some(20.0),
            }),
        ])
        .unwrap();
        assert_eq!(
            sw.sql,
            "session_id IN (?, ?) AND (cwd IN (?) OR cwd IS NULL) AND live = 1 AND CAST(created_at AS INTEGER) >= ? AND CAST(created_at AS INTEGER) <= ?"
        );
        assert_eq!(sw.predicate_count, 5);
        assert_eq!(sw.params.len(), 5);

        let empty_where = build_session_where(&[SessionResultFilter::Id(vec![])]).unwrap();
        assert_eq!(empty_where.sql, "0");
        assert!(empty_where.params.is_empty());

        let ew = build_event_where(&[
            SessionEventMetadataFilter::Seq(SessionResultRange {
                from: Some(1.0),
                to: None,
            }),
            SessionEventMetadataFilter::Surface(vec![SessionEventSurface::Current]),
        ])
        .unwrap();
        assert_eq!(ew.sql, "CAST(seq AS INTEGER) >= ? AND surface IN (?)");
        assert_eq!(ew.predicate_count, 2);
    }

    #[test]
    fn request_fingerprint_canonicalizes_values_and_clauses() {
        let req_a = normalize_session_request(
            "  hello   world ",
            &[
                SessionResultFilter::Cwd(vec![Some("/b".into()), None, Some("/a".into())]),
                SessionResultFilter::Availability(vec![
                    SessionAvailability::Persisted,
                    SessionAvailability::Live,
                ]),
            ],
            &[SessionEventMetadataFilter::Surface(vec![
                SessionEventSurface::Shadowed,
                SessionEventSurface::Current,
            ])],
            Some(10),
            None,
            QueryLimits {
                default_limit: 20,
                max_limit: 50,
            },
        )
        .unwrap();

        let req_b = normalize_session_request(
            "hello world",
            &[
                SessionResultFilter::Availability(vec![
                    SessionAvailability::Live,
                    SessionAvailability::Persisted,
                ]),
                SessionResultFilter::Cwd(vec![Some("/a".into()), Some("/b".into()), None]),
            ],
            &[SessionEventMetadataFilter::Surface(vec![
                SessionEventSurface::Current,
                SessionEventSurface::Shadowed,
            ])],
            Some(10),
            None,
            QueryLimits {
                default_limit: 20,
                max_limit: 50,
            },
        )
        .unwrap();

        let fp_a = request_fingerprint(NormalizedSearchRequest::Sessions(&req_a)).unwrap();
        let fp_b = request_fingerprint(NormalizedSearchRequest::Sessions(&req_b)).unwrap();
        assert_eq!(fp_a, fp_b);
        assert!(fp_a.contains("\"scope\":\"sessions\""));

        let ev = normalize_event_request(
            sid("s9"),
            "alpha",
            &[SessionEventMetadataFilter::Seq(SessionResultRange {
                from: Some(1.0),
                to: None,
            })],
            None,
            None,
            QueryLimits {
                default_limit: 5,
                max_limit: 10,
            },
        )
        .unwrap();
        let ev_fp = request_fingerprint(NormalizedSearchRequest::Events(&ev)).unwrap();
        assert!(ev_fp.contains("\"scope\":\"events\""));
        assert!(ev_fp.contains("\"from\":1,\"to\":null"));
    }

    #[test]
    fn make_snippet_strips_markers_normalizes_ws_and_bounds_codepoints() {
        let marked = format!("  hello   \n\t {FTS_HIGHLIGHT_START}世界{FTS_HIGHLIGHT_END}   again  ");
        assert_eq!(make_snippet(&marked, 50).unwrap(), "hello 世界 again");
        assert_eq!(make_snippet(&marked, 1).unwrap(), "…");
        assert_eq!(make_snippet(&marked, 0).unwrap(), "");

        let long_marked = format!(
            "prefix words before {FTS_HIGHLIGHT_START}靶心{FTS_HIGHLIGHT_END} trailing words after"
        );
        let snip = make_snippet(&long_marked, 12).unwrap();
        assert!(snip.chars().count() <= 12);
        assert!(snip.contains("靶心"));
        assert!(snip.starts_with('…'));
        assert!(snip.ends_with('…'));
    }

    #[test]
    fn sqlite_schema_open_decisions_and_quote_identifier() {
        assert_eq!(
            decide_search_database_open(0, 0, &[]).unwrap(),
            SearchDatabaseOpenDecision::InitializeFresh
        );
        assert_eq!(
            decide_search_database_open(0x1234, 0, &[]).unwrap(),
            SearchDatabaseOpenDecision::RejectForeignApplication {
                application_id: 0x1234
            }
        );
        assert_eq!(
            decide_search_database_open(0, 0, &["other".into()]).unwrap(),
            SearchDatabaseOpenDecision::RejectUnrecognizedNonEmpty { table_count: 1 }
        );
        let derived: Vec<String> = DERIVED_USER_TABLES.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(
            decide_search_database_open(SESSION_QUERY_SQLITE_APPLICATION_ID, 8, &derived).unwrap(),
            SearchDatabaseOpenDecision::AcceptExisting
        );
        assert_eq!(
            decide_search_database_open(SESSION_QUERY_SQLITE_APPLICATION_ID, 7, &derived).unwrap(),
            SearchDatabaseOpenDecision::ResetDerived {
                tables_to_drop: derived.clone()
            }
        );
        let mut with_extra = derived;
        with_extra.push("foreign_table".into());
        assert_eq!(
            decide_search_database_open(SESSION_QUERY_SQLITE_APPLICATION_ID, 8, &with_extra)
                .unwrap(),
            SearchDatabaseOpenDecision::RejectUnknownUserTables {
                unknown_tables: vec!["foreign_table".into()]
            }
        );
        assert_eq!(quote_identifier("a\"b").unwrap(), "\"a\"\"b\"");
    }

    #[test]
    fn tool_session_list_resolve_page_sort_and_slice() {
        assert_eq!(
            resolve_page(PageInput::default()).unwrap(),
            ResolvedPage {
                limit: 20,
                offset: 0
            }
        );
        assert!(resolve_page(PageInput {
            limit: Some(0),
            offset: None
        })
        .is_err());
        assert!(resolve_page(PageInput {
            limit: Some(101),
            offset: None
        })
        .is_err());
        assert!(resolve_page(PageInput {
            limit: Some(10),
            offset: Some(-1)
        })
        .is_err());

        let entries = vec![
            SessionListEntry {
                session_id: sid("b"),
                title: Some("B".into()),
                created_at: 100,
                last_prompt_at: Some(300),
                origin: None,
                archived: false,
            },
            SessionListEntry {
                session_id: sid("a"),
                title: Some("A".into()),
                created_at: 300,
                last_prompt_at: None,
                origin: None,
                archived: false,
            },
            SessionListEntry {
                session_id: sid("sub"),
                title: None,
                created_at: 999,
                last_prompt_at: None,
                origin: Some(SessionOrigin::Subagent),
                archived: false,
            },
            SessionListEntry {
                session_id: sid("arch"),
                title: None,
                created_at: 999,
                last_prompt_at: None,
                origin: None,
                archived: true,
            },
        ];
        let page = select_session_list_page(
            &entries,
            false,
            ResolvedPage {
                limit: 10,
                offset: 0,
            },
        )
        .unwrap();
        assert_eq!(page.len(), 2);
        // Tie on updated_at=300 broken by session_id asc ("a" before "b")
        assert_eq!(page[0].session_id, sid("a"));
        assert_eq!(page[1].session_id, sid("b"));

        // Out-of-range offset returns empty slice without panic
        let empty = select_session_list_page(
            &entries,
            false,
            ResolvedPage {
                limit: 10,
                offset: usize::MAX,
            },
        )
        .unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn markdown_helpers_and_format_session_markdown() {
        assert_eq!(normalized_title(None), UNTITLED_SESSION_MARKDOWN_TITLE);
        assert_eq!(normalized_title(Some("  hi\r\nthere \n")), "hi there");
        assert_eq!(quote_markdown("a\r\n\nb\n\n"), "> a\n>\n> b");
        assert_eq!(
            fenced_code_block("has ``` backticks\n", "md", true),
            "````md\nhas ``` backticks\n````"
        );
        assert_eq!(
            trim_blank_edge_lines("\n  \n  keep indent\n\n  more  \n  \n"),
            "  keep indent\n\n  more  "
        );
        assert_eq!(
            close_unfinished_fence("```rust\nfn main() {}"),
            "```rust\nfn main() {}\n```"
        );
        assert_eq!(
            escape_wrapper_tags("<details><summary>x</SUMMARY></details>"),
            "&lt;details>&lt;summary>x&lt;/SUMMARY>&lt;/details>"
        );
        // Code inside fence is preserved unescaped
        let fenced_details = "```html\n<details></details>\n```\n<details>";
        let escaped = escape_wrapper_tags_outside_fences(fenced_details);
        assert!(escaped.contains("```html\n<details></details>\n```"));
        assert!(escaped.ends_with("&lt;details>"));

        assert_eq!(label_name(Some("  my]file\t.png ")), "my\\]file .png");
        assert_eq!(label_name(Some("   ")), "attachment");
        assert_eq!(
            image_label(&ImageAttachmentRef {
                name: Some("pic.png".into()),
                width: 800,
                height: 600,
                bytes: 1234,
            }),
            "[Image: pic.png (800×600, 1234 bytes)]"
        );
        assert_eq!(
            file_label(&FileAttachmentRef {
                name: None,
                bytes: 42,
            }),
            "[File: attachment (42 bytes)]"
        );
        assert_eq!(
            json_arguments("{\"a\":1}", JsonLimits::default()),
            "{\n  \"a\": 1\n}"
        );
        assert_eq!(json_arguments("{bad json", JsonLimits::default()), "{bad json");

        let events = vec![
            SessionEventInput {
                seq: 0,
                time: 10,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::SessionTitle {
                    title: "Demo\nTitle".into(),
                },
            },
            SessionEventInput {
                seq: 1,
                time: 20,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TurnStart,
            },
            SessionEventInput {
                seq: 2,
                time: 30,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::UserMessage {
                    source_kind: UserMessageSourceKind::User,
                    content: vec![SessionContentBlock::Text("Hello".into())],
                },
            },
            SessionEventInput {
                seq: 3,
                time: 40,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::ToolCall {
                    call_id: "t1".into(),
                    name: "echo".into(),
                    arguments: "{\"x\":1}".into(),
                },
            },
            SessionEventInput {
                seq: 4,
                time: 50,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::ToolResult {
                    tool_call_id: "t1".into(),
                    content: vec![SessionContentBlock::Text("done".into())],
                    is_error: false,
                    error: None,
                },
            },
            SessionEventInput {
                seq: 5,
                time: 60,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::AssistantMessage {
                    content: vec![SessionContentBlock::Text("All set!".into())],
                },
            },
        ];
        let md = format_session_markdown(&events, Some("/tmp/s1.jsonl")).unwrap();
        assert!(md.starts_with("# Demo Title\n\nSession file:\n\n```text\n/tmp/s1.jsonl\n```"));
        assert!(md.contains("> Hello"));
        assert!(md.contains("<details><summary>1 previous message</summary>"));
        assert!(md.ends_with("All set!\n"));
    }

    #[test]
    fn redacted_debug_and_error_conversion_do_not_leak_payloads() {
        let hdr = sample_header("s1", 10, Some("/secret/workspace/path"), None);
        assert!(!format!("{hdr:?}").contains("/secret/workspace"));

        let err = SessionQueryError::new(
            SessionQueryErrorCode::SessionQueryInvalidFilter,
            "sensitive query text",
            "loc",
            "hint",
        );
        assert!(!format!("{err:?}").contains("sensitive query text"));
        let he: HarnessError = err.into();
        assert_eq!(he.code, ErrorCode::InvalidInput);
    }

    #[test]
    fn turn_end_variants_and_non_ascii_and_oversized_boundaries_never_panic() {
        for (reason, expected) in [
            (TurnEndReason::Aborted, "aborted"),
            (TurnEndReason::MaxTokens, "max-tokens"),
            (TurnEndReason::Interrupted, "interrupted"),
            (TurnEndReason::Completed, ""),
            (TurnEndReason::Unknown, ""),
        ] {
            let ev = SessionEventInput {
                seq: 0,
                time: 0,
                surface_op: SurfaceOp::None,
                payload: SessionEventPayload::TurnEnd { reason },
            };
            assert_eq!(extract_session_event_text(&ev).unwrap(), expected);
        }

        // Oversized query and text filter fail closed
        let huge = "a".repeat(MAX_QUERY_BYTES + 1);
        assert_eq!(
            normalize_query(&huge).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidQuery
        );
        assert_eq!(
            compile_session_text_filter(&huge).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidFilter
        );
        assert_eq!(
            quote_fts_data(&huge).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidQuery
        );

        // Oversized SQLite identifier and user tables fail closed
        assert_eq!(
            quote_identifier(&"x".repeat(MAX_IDENTIFIER_BYTES + 1))
                .unwrap_err()
                .code,
            SessionQueryErrorCode::SessionQueryIndexFailed
        );
        let too_many_tables = vec!["t".to_owned(); MAX_USER_TABLES + 1];
        assert_eq!(
            decide_search_database_open(0, 0, &too_many_tables)
                .unwrap_err()
                .code,
            SessionQueryErrorCode::SessionQueryIndexFailed
        );

        // Non-ASCII markdown & snippet safety
        let emoji_md = format_session_markdown(
            &[SessionEventInput {
                seq: 0,
                time: 1,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::UserMessage {
                    source_kind: UserMessageSourceKind::User,
                    content: vec![SessionContentBlock::Text("你好 🚀\r\n世界".into())],
                },
            }],
            None,
        )
        .unwrap();
        assert!(emoji_md.contains("> 你好 🚀\n> 世界"));
        assert!(emoji_md.starts_with("# Untitled Session\n"));
        assert_eq!(
            make_snippet("🚀✨🎉🔥", 2).unwrap(),
            "🚀…"
        );
    }

    #[test]
    fn sqlite_where_enforces_fts5_predicate_budget_and_nullable_parent_only_null() {
        let only_null = build_session_where(&[SessionResultFilter::Parent(vec![None])]).unwrap();
        assert_eq!(only_null.sql, "(parent_session IS NULL)");
        assert!(only_null.params.is_empty());

        // 15 clauses exceed SQLITE_FTS5_OUTER_PREDICATE_LIMIT (14)
        let many: Vec<SessionEventMetadataFilter> = (0..15)
            .map(|i| {
                SessionEventMetadataFilter::Seq(SessionResultRange {
                    from: Some(i as f64),
                    to: None,
                })
            })
            .collect();
        assert_eq!(
            build_event_where(&many).unwrap_err().code,
            SessionQueryErrorCode::SessionQueryInvalidFilter
        );
    }

    #[test]
    fn markdown_unmatched_tool_result_and_tilde_fence_closure() {
        assert_eq!(
            close_unfinished_fence("~~~sh\necho hi"),
            "~~~sh\necho hi\n~~~"
        );
        // Backtick opening fence with backtick in info string is NOT a valid fence
        assert_eq!(
            close_unfinished_fence("```a`b\nhello"),
            "```a`b\nhello"
        );
        // Unmatched tool result emits "unknown" tool heading and error reason
        let md = format_session_markdown(
            &[SessionEventInput {
                seq: 1,
                time: 10,
                surface_op: SurfaceOp::Append,
                payload: SessionEventPayload::ToolResult {
                    tool_call_id: "orphan".into(),
                    content: vec![SessionContentBlock::Text("stderr text".into())],
                    is_error: true,
                    error: Some(ToolErrorInfo {
                        name: None,
                        code: None,
                        reason: Some("bad </details> input".into()),
                    }),
                },
            }],
            None,
        )
        .unwrap();
        assert!(md.contains("**Tool: `unknown`**"));
        assert!(md.contains("**Result (error)**"));
        assert!(md.contains("Error: bad &lt;/details> input"));
    }
}
