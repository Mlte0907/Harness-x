//! Request validation and query planning for cross-session and single-session searches.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:1-250`
//!     (`SearchQueryPlanConfig`, `ResolvedSessionSearchQuery`, `ResolvedWithinSearchQuery`,
//!     `resolveSessionSearchQuery`, `resolveWithinSearchQuery`, `compileSessionPredicate`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (fail-closed validation, bounded filter lists & query
//!     byte cap, zero panic)
//! - **Known Differences (`known_differences`)**:
//!   - Inverted numeric ranges (`from > to`) on `created_at`, `event_time`, `event_seq`, `seq`,
//!     and `time` are rejected fail-closed with `SESSION_SEARCH_INVALID_FILTER` per M2-040
//!     acceptance (upstream `query-plan.ts:199-201` treated inverted `createdAt` as an impossible
//!     predicate returning zero hits).

use std::collections::HashSet;

use harness_types::SessionId;

use crate::error::{SessionSearchError, SessionSearchErrorCode};
use crate::types::{
    SessionSearchField, SessionSearchNumberRange, SessionSearchQuery, SessionSearchScope,
    SessionSearchWithinQuery,
};

/// Maximum UTF-8 byte length accepted for a query string (`own-design` DoS cap).
pub const MAX_QUERY_BYTES: usize = 4_096;

/// Maximum number of items accepted in any filter list (`scope.paths`, `include_session_ids`,
/// `exclude_session_ids`, `origins`, `parent_sessions`) (`own-design` DoS cap).
pub const MAX_FILTER_ITEMS: usize = 10_000;

/// Resolved configuration limits and field sets consumed during query planning
/// (`query-plan.ts:17-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchQueryPlanConfig {
    /// Fields currently indexed by the provider.
    pub indexed_fields: Vec<SessionSearchField>,
    /// Fields searched when a query omits `fields`.
    pub default_fields: Vec<SessionSearchField>,
    /// Default `limit` when omitted.
    pub default_limit: usize,
    /// Largest accepted `limit`.
    pub max_limit: usize,
}

/// Validated cross-session or workspace search specification (`query-plan.ts:25-39`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSessionSearchQuery {
    /// Trimmed non-empty search text.
    pub query: String,
    /// Deduplicated workspace paths when scoped to `Workspace`, or `None` for `Global`.
    pub workspace_paths: Option<Vec<String>>,
    /// Require session `cwd.is_some()`.
    pub require_cwd: bool,
    /// Whether `title` is included among active indexed fields.
    pub search_title: bool,
    /// Active non-title indexed fields.
    pub event_fields: Vec<SessionSearchField>,
    /// Deduplicated session ID allowlist.
    pub include_session_ids: Option<Vec<SessionId>>,
    /// Deduplicated session ID denylist.
    pub exclude_session_ids: Option<Vec<SessionId>>,
    /// Deduplicated origin allowlist (`None` matches root/ordinary sessions).
    pub origins: Option<Vec<Option<String>>>,
    /// Deduplicated parent session allowlist (`None` matches root sessions).
    pub parent_sessions: Option<Vec<Option<SessionId>>>,
    /// Validated `created_at` range.
    pub created_at: Option<SessionSearchNumberRange>,
    /// Validated `event_time` range.
    pub event_time: Option<SessionSearchNumberRange>,
    /// Validated `event_seq` range.
    pub event_seq: Option<SessionSearchNumberRange>,
    /// Validated hit limit (`1..=max_limit`).
    pub limit: usize,
}

impl ResolvedSessionSearchQuery {
    /// Returns `true` when the filter combination can match zero sessions regardless of index
    /// contents (`query-plan.ts:182-201`).
    pub fn is_impossible(&self) -> bool {
        if !self.search_title && self.event_fields.is_empty() {
            return true;
        }
        if self.workspace_paths.as_ref().is_some_and(Vec::is_empty) {
            return true;
        }
        if self.include_session_ids.as_ref().is_some_and(Vec::is_empty) {
            return true;
        }
        if self.origins.as_ref().is_some_and(Vec::is_empty) {
            return true;
        }
        if self.parent_sessions.as_ref().is_some_and(Vec::is_empty) {
            return true;
        }
        false
    }
}

/// Validated single-session search specification (`query-plan.ts:42-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedWithinSearchQuery {
    /// Target session identity.
    pub session_id: SessionId,
    /// Trimmed non-empty search text.
    pub query: String,
    /// Whether `title` is included among active indexed fields.
    pub search_title: bool,
    /// Active non-title indexed fields.
    pub event_fields: Vec<SessionSearchField>,
    /// Validated event sequence range.
    pub seq: Option<SessionSearchNumberRange>,
    /// Validated event timestamp range.
    pub time: Option<SessionSearchNumberRange>,
    /// Validated match limit (`1..=max_limit`).
    pub limit: usize,
}

fn resolve_limit(
    limit: Option<usize>,
    config: &SearchQueryPlanConfig,
) -> Result<usize, SessionSearchError> {
    let resolved = limit.unwrap_or(config.default_limit);
    if resolved == 0 || resolved > config.max_limit {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidLimit,
            format!(
                "session-search limit must be an integer between 1 and {}",
                config.max_limit
            ),
            format!("integer in 1..={}", config.max_limit),
            format!("{resolved}"),
            "harness-session-search::query_plan::resolve_limit (upstream: query-plan.ts:59-68)",
            "pass a limit within 1..=capabilities.max_limit",
        ));
    }
    Ok(resolved)
}

fn resolve_range(
    label: &'static str,
    range: Option<SessionSearchNumberRange>,
) -> Result<Option<SessionSearchNumberRange>, SessionSearchError> {
    let Some(r) = range else {
        return Ok(None);
    };
    if r.is_inverted() {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidFilter,
            format!("{label}.from must not exceed {label}.to"),
            format!("{label}.from <= {label}.to"),
            format!("from={:?}, to={:?}", r.from, r.to),
            "harness-session-search::query_plan::resolve_range (upstream: query-plan.ts:70-86,199-201)",
            "ensure range.from <= range.to or omit one bound",
        ));
    }
    Ok(Some(r))
}

fn resolve_fields(
    requested: Option<&[SessionSearchField]>,
    config: &SearchQueryPlanConfig,
) -> Result<(bool, Vec<SessionSearchField>), SessionSearchError> {
    if let Some(req) = requested {
        if req.is_empty() {
            return Err(SessionSearchError::new(
                SessionSearchErrorCode::SessionSearchInvalidFilter,
                "session-search fields must not be empty",
                "non-empty field list or None",
                "empty slice",
                "harness-session-search::query_plan::resolve_fields (upstream: query-plan.ts:88-100)",
                "omit fields to use defaults or specify at least one SessionSearchField",
            ));
        }
    }
    let source = requested.unwrap_or(config.default_fields.as_slice());
    let indexed: HashSet<SessionSearchField> = config.indexed_fields.iter().copied().collect();
    let mut seen: HashSet<SessionSearchField> = HashSet::new();
    let mut search_title = false;
    let mut event_fields = Vec::new();
    for &field in source {
        if !indexed.contains(&field) || !seen.insert(field) {
            continue;
        }
        if field == SessionSearchField::Title {
            search_title = true;
        } else {
            event_fields.push(field);
        }
    }
    Ok((search_title, event_fields))
}

fn validate_query_text(query: &str) -> Result<String, SessionSearchError> {
    let location =
        "harness-session-search::query_plan::validate_query_text (upstream: query-plan.ts:102-113)";
    if query.len() > MAX_QUERY_BYTES {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidQuery,
            format!("session-search query exceeds maximum {MAX_QUERY_BYTES} bytes"),
            format!("query <= {MAX_QUERY_BYTES} UTF-8 bytes"),
            format!("{} bytes", query.len()),
            location,
            "shorten query text to <= 4096 UTF-8 bytes",
        ));
    }
    if query.contains('\0') {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidQuery,
            "session-search query must not contain NUL",
            "query string without NUL byte",
            "query contains NUL",
            location,
            "strip NUL bytes from query before searching",
        ));
    }
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidQuery,
            "session-search query must contain non-whitespace text",
            "non-empty query string",
            "empty or whitespace-only query",
            location,
            "provide at least one non-whitespace search term",
        ));
    }
    Ok(trimmed.to_owned())
}

fn dedup_capped<T>(
    label: &'static str,
    items: &[T],
) -> Result<Vec<T>, SessionSearchError>
where
    T: Eq + std::hash::Hash + Clone,
{
    if items.len() > MAX_FILTER_ITEMS {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidFilter,
            format!("{label} exceeds maximum {MAX_FILTER_ITEMS} entries"),
            format!("at most {MAX_FILTER_ITEMS} items"),
            format!("{} items", items.len()),
            "harness-session-search::query_plan::dedup_capped (own-design DoS bound)",
            "reduce the number of filter entries below MAX_FILTER_ITEMS",
        ));
    }
    let mut seen: HashSet<&T> = HashSet::with_capacity(items.len());
    let mut out: Vec<T> = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item) {
            out.push(item.clone());
        }
    }
    Ok(out)
}

/// Validate and normalize a cross-session or workspace search query
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:121-145`).
pub fn resolve_session_search_query(
    request: &SessionSearchQuery,
    config: &SearchQueryPlanConfig,
) -> Result<ResolvedSessionSearchQuery, SessionSearchError> {
    let query = validate_query_text(&request.query)?;
    let limit = resolve_limit(request.limit, config)?;
    let (search_title, event_fields) = resolve_fields(request.fields.as_deref(), config)?;

    let workspace_paths = match request.scope.as_ref() {
        Some(SessionSearchScope::Workspace { paths }) => {
            Some(dedup_capped("scope.paths", paths)?)
        }
        Some(SessionSearchScope::Global) | None => None,
    };

    let include_session_ids = match request.include_session_ids.as_deref() {
        Some(ids) => Some(dedup_capped("include_session_ids", ids)?),
        None => None,
    };
    let exclude_session_ids = match request.exclude_session_ids.as_deref() {
        Some(ids) => Some(dedup_capped("exclude_session_ids", ids)?),
        None => None,
    };
    let origins = match request.origins.as_deref() {
        Some(vals) => Some(dedup_capped("origins", vals)?),
        None => None,
    };
    let parent_sessions = match request.parent_sessions.as_deref() {
        Some(vals) => Some(dedup_capped("parent_sessions", vals)?),
        None => None,
    };

    let created_at = resolve_range("created_at", request.created_at)?;
    let event_time = resolve_range("event_time", request.event_time)?;
    let event_seq = resolve_range("event_seq", request.event_seq)?;

    Ok(ResolvedSessionSearchQuery {
        query,
        workspace_paths,
        require_cwd: request.require_cwd,
        search_title,
        event_fields,
        include_session_ids,
        exclude_session_ids,
        origins,
        parent_sessions,
        created_at,
        event_time,
        event_seq,
        limit,
    })
}

/// Validate and normalize a single-session search query
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:153-173`).
pub fn resolve_within_search_query(
    request: &SessionSearchWithinQuery,
    config: &SearchQueryPlanConfig,
) -> Result<ResolvedWithinSearchQuery, SessionSearchError> {
    if request.session_id.as_str().trim().is_empty() {
        return Err(SessionSearchError::new(
            SessionSearchErrorCode::SessionSearchInvalidFilter,
            "session-search session_id must be non-empty",
            "non-whitespace SessionId",
            "whitespace-only SessionId",
            "harness-session-search::query_plan::resolve_within_search_query (upstream: query-plan.ts:157-159)",
            "pass a valid non-empty SessionId",
        ));
    }
    let query = validate_query_text(&request.query)?;
    let limit = resolve_limit(request.limit, config)?;
    let (search_title, event_fields) = resolve_fields(request.fields.as_deref(), config)?;
    let seq = resolve_range("seq", request.seq)?;
    let time = resolve_range("time", request.time)?;

    Ok(ResolvedWithinSearchQuery {
        session_id: request.session_id.clone(),
        query,
        search_title,
        event_fields,
        seq,
        time,
        limit,
    })
}
