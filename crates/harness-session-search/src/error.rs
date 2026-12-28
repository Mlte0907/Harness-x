//! Closed session-search error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/types.ts:18-39`
//!     (`SessionSearchErrorCode` closed 10-value union)
//!   - `upstream/dsh/packages/session-search/session-search/src/index.ts:52-65`
//!     (`SessionSearchError`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum making invalid codes unrepresentable)
//!   - `AGENTS.md` §6 (structured machine-readable five-field diagnostics; never embed secrets or
//!     full session/query payloads in errors)

use std::fmt;

/// All 10 closed `SessionSearchErrorCode` wire strings in upstream order
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:18-39`).
pub const SESSION_SEARCH_ERROR_CODES: [&str; 10] = [
    "SESSION_SEARCH_ABORTED",
    "SESSION_SEARCH_CLOSED",
    "SESSION_SEARCH_DISABLED",
    "SESSION_SEARCH_INDEX_FAILED",
    "SESSION_SEARCH_INVALID_CONFIG",
    "SESSION_SEARCH_INVALID_FILTER",
    "SESSION_SEARCH_INVALID_LIMIT",
    "SESSION_SEARCH_INVALID_QUERY",
    "SESSION_SEARCH_SESSION_NOT_FOUND",
    "SESSION_SEARCH_SOURCE_UNAVAILABLE",
];

/// Closed error codes raised by session search services
/// (`upstream/dsh/packages/session-search/session-search/src/types.ts:18-39`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionSearchErrorCode {
    /// The caller's signal aborted the search.
    SessionSearchAborted,
    /// The provider was closed; it accepts no further queries.
    SessionSearchClosed,
    /// No usable `sessionSearch` provider is mounted or enabled.
    SessionSearchDisabled,
    /// The provider's index could not be opened, read, or written (or exceeded capacity bounds).
    SessionSearchIndexFailed,
    /// The provider configuration was rejected when it loaded.
    SessionSearchInvalidConfig,
    /// A filter, range, or field selection of the request was rejected.
    SessionSearchInvalidFilter,
    /// The requested `limit` is not a positive integer within `capabilities().max_limit`.
    SessionSearchInvalidLimit,
    /// The search text is empty, contains NUL, or exceeds bounds.
    SessionSearchInvalidQuery,
    /// `search_session()` named a Session the source does not store.
    SessionSearchSessionNotFound,
    /// The store the provider reads Sessions from is missing or unreadable.
    SessionSearchSourceUnavailable,
}

impl SessionSearchErrorCode {
    /// Upstream wire string representation (`types.ts:18-39`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionSearchAborted => "SESSION_SEARCH_ABORTED",
            Self::SessionSearchClosed => "SESSION_SEARCH_CLOSED",
            Self::SessionSearchDisabled => "SESSION_SEARCH_DISABLED",
            Self::SessionSearchIndexFailed => "SESSION_SEARCH_INDEX_FAILED",
            Self::SessionSearchInvalidConfig => "SESSION_SEARCH_INVALID_CONFIG",
            Self::SessionSearchInvalidFilter => "SESSION_SEARCH_INVALID_FILTER",
            Self::SessionSearchInvalidLimit => "SESSION_SEARCH_INVALID_LIMIT",
            Self::SessionSearchInvalidQuery => "SESSION_SEARCH_INVALID_QUERY",
            Self::SessionSearchSessionNotFound => "SESSION_SEARCH_SESSION_NOT_FOUND",
            Self::SessionSearchSourceUnavailable => "SESSION_SEARCH_SOURCE_UNAVAILABLE",
        }
    }

    /// Parse an upstream wire error code string (`types.ts:18-39`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SESSION_SEARCH_ABORTED" => Some(Self::SessionSearchAborted),
            "SESSION_SEARCH_CLOSED" => Some(Self::SessionSearchClosed),
            "SESSION_SEARCH_DISABLED" => Some(Self::SessionSearchDisabled),
            "SESSION_SEARCH_INDEX_FAILED" => Some(Self::SessionSearchIndexFailed),
            "SESSION_SEARCH_INVALID_CONFIG" => Some(Self::SessionSearchInvalidConfig),
            "SESSION_SEARCH_INVALID_FILTER" => Some(Self::SessionSearchInvalidFilter),
            "SESSION_SEARCH_INVALID_LIMIT" => Some(Self::SessionSearchInvalidLimit),
            "SESSION_SEARCH_INVALID_QUERY" => Some(Self::SessionSearchInvalidQuery),
            "SESSION_SEARCH_SESSION_NOT_FOUND" => Some(Self::SessionSearchSessionNotFound),
            "SESSION_SEARCH_SOURCE_UNAVAILABLE" => Some(Self::SessionSearchSourceUnavailable),
            _ => None,
        }
    }
}

impl fmt::Display for SessionSearchErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured failure returned by `harness-session-search` (`types.ts:18-39`, `index.ts:52-65`,
/// `AGENTS.md` §6).
///
/// Full session text and raw secret-bearing payloads must NEVER be interpolated into any field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSearchError {
    /// Closed upstream error code.
    pub code: SessionSearchErrorCode,
    /// Concise machine- and agent-friendly diagnostic message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or input summary (redacted).
    pub found: String,
    /// Module/function location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl SessionSearchError {
    /// Construct a structured session-search error.
    pub fn new(
        code: SessionSearchErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }

    /// Convenience constructor for `SESSION_SEARCH_CLOSED` (`index.ts:535-537`).
    pub fn closed(location: &'static str) -> Self {
        Self::new(
            SessionSearchErrorCode::SessionSearchClosed,
            "session search is closed",
            "open session search index",
            "closed index",
            location,
            "create or acquire an open session search index before querying or mutating",
        )
    }

    /// Convenience constructor for `SESSION_SEARCH_ABORTED` (`index.ts:558-560`).
    pub fn aborted(location: &'static str) -> Self {
        Self::new(
            SessionSearchErrorCode::SessionSearchAborted,
            "session search was cancelled",
            "non-aborted search options",
            "aborted = true",
            location,
            "retry with a fresh non-aborted search request",
        )
    }
}

impl fmt::Display for SessionSearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for SessionSearchError {}
