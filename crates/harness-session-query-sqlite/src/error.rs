//! Redacted structured error helpers mapping I/O, SQLite, cursor, and Bar v2
//! failures into [`SessionQueryError`] without ever exposing query text,
//! document text, snippet text, or full filesystem paths.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query/src/config.ts:29-57`
//!     (`SessionQueryErrorCode`, `SessionQueryError`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:334-340,1014-1097`
//!     (`SESSION_QUERY_SEARCH_DISABLED`, `SESSION_QUERY_INVALID_CONFIG`,
//!     `SESSION_QUERY_INVALID_CURSOR`, `SESSION_QUERY_STALE_CURSOR`,
//!     `SESSION_QUERY_INDEX_FAILED`, `SESSION_QUERY_SESSION_NOT_FOUND`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     diagnostics; raw SQLite messages, query text, document text, and paths
//!     never enter error strings or `Debug`)

use std::io;

use harness_session_query::{SessionQueryError, SessionQueryErrorCode};

/// Format a `rusqlite::Error` into a redacted token containing only its SQLite
/// result/extended code or enum kind (never SQL text, bindings, or paths).
pub(crate) fn redact_sqlite_error(err: &rusqlite::Error) -> String {
    match err {
        rusqlite::Error::SqliteFailure(ffi_err, _) => format!(
            "sqlite_code={:?}, extended_code={}",
            ffi_err.code, ffi_err.extended_code
        ),
        rusqlite::Error::InvalidPath(_) => "sqlite_error=invalid_path".to_owned(),
        rusqlite::Error::NulError(_) => "sqlite_error=nul_byte".to_owned(),
        rusqlite::Error::Utf8Error(_, _) => "sqlite_error=invalid_utf8".to_owned(),
        rusqlite::Error::InvalidColumnType(_, _, col_type) => {
            format!("sqlite_error=invalid_column_type({col_type:?})")
        }
        rusqlite::Error::FromSqlConversionFailure(_, col_type, _) => {
            format!("sqlite_error=from_sql_conversion({col_type:?})")
        }
        rusqlite::Error::QueryReturnedNoRows => "sqlite_error=no_rows".to_owned(),
        rusqlite::Error::InvalidQuery => "sqlite_error=invalid_query".to_owned(),
        rusqlite::Error::MultipleStatement => "sqlite_error=multiple_statement".to_owned(),
        rusqlite::Error::ExecuteReturnedResults => {
            "sqlite_error=execute_returned_results".to_owned()
        }
        _ => "sqlite_error=engine_failure".to_owned(),
    }
}

pub(crate) fn invalid_config(
    detail: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryInvalidConfig,
        format!("session-search SQLite config: {}", detail.into()),
        location,
        fix_hint,
    )
}

pub(crate) fn io_index_error(
    op: &'static str,
    err: &io::Error,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryIndexFailed,
        format!("session-search SQLite {op} failed (io_error_kind={:?})", err.kind()),
        location,
        fix_hint,
    )
}

pub(crate) fn sqlite_index_error(
    op: &'static str,
    err: &rusqlite::Error,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryIndexFailed,
        format!(
            "session-search SQLite {op} failed ({})",
            redact_sqlite_error(err)
        ),
        location,
        fix_hint,
    )
}

pub(crate) fn index_failed(
    detail: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryIndexFailed,
        detail,
        location,
        fix_hint,
    )
}

pub(crate) fn index_closed(location: &'static str) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryIndexFailed,
        "session-search SQLite index is closed",
        location,
        "open a new SqliteSessionQueryEngine before searching or reconciling",
    )
}

pub(crate) fn search_disabled(location: &'static str) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQuerySearchDisabled,
        "session search is disabled: this deployment configures the session-query index with openAt \"never\"",
        location,
        "configure OpenAt::Startup or OpenAt::FirstSearch to enable full-text search",
    )
}

pub(crate) fn invalid_cursor(
    reason: &'static str,
    location: &'static str,
) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryInvalidCursor,
        format!("session-search cursor is invalid ({reason})"),
        location,
        "supply a cursor returned for the same engine instance, scope, and normalized request",
    )
}

pub(crate) fn stale_cursor(location: &'static str) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQueryStaleCursor,
        "session-search cursor is stale because its relevant corpus changed",
        location,
        "restart pagination from the first page without a cursor",
    )
}

pub(crate) fn session_not_found(location: &'static str) -> SessionQueryError {
    SessionQueryError::new(
        SessionQueryErrorCode::SessionQuerySessionNotFound,
        "target session not found in indexed corpus",
        location,
        "verify the session id exists in live or visible persisted sessions before searching events",
    )
}
