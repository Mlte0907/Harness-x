//! Redacted structured error helpers mapping I/O, SQLite, Bar v2, and Cordis
//! failures into [`SessionSearchError`] without ever exposing query text,
//! document text, snippet text, or full filesystem paths.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/types.ts:18-39`
//!     (`SessionSearchErrorCode`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/database.ts:104-142`
//!     (`SESSION_SEARCH_INDEX_FAILED`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:360-362,535-537,594-599`
//!     (`SESSION_SEARCH_SESSION_NOT_FOUND`, `SESSION_SEARCH_CLOSED`,
//!     `SESSION_SEARCH_INVALID_CONFIG`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     diagnostics; raw SQLite messages, query text, document text, and full
//!     paths never enter error strings or `Debug`)

use std::io;

use harness_session_search::{SessionSearchError, SessionSearchErrorCode};
use harness_types::{ErrorCode, HarnessError};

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
    message: impl Into<String>,
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchInvalidConfig,
        message,
        expected,
        found,
        location,
        fix_hint,
    )
}

pub(crate) fn invalid_filter(
    message: impl Into<String>,
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchInvalidFilter,
        message,
        expected,
        found,
        location,
        fix_hint,
    )
}

pub(crate) fn io_index_error(
    op: &'static str,
    err: &io::Error,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchIndexFailed,
        format!("session-search SQLite {op} failed"),
        "successful filesystem operation",
        format!("io_error_kind={:?}", err.kind()),
        location,
        fix_hint,
    )
}

pub(crate) fn sqlite_index_error(
    op: &'static str,
    err: &rusqlite::Error,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchIndexFailed,
        format!("session-search SQLite {op} failed"),
        "successful SQLite operation",
        redact_sqlite_error(err),
        location,
        fix_hint,
    )
}

pub(crate) fn index_failed(
    message: impl Into<String>,
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchIndexFailed,
        message,
        expected,
        found,
        location,
        fix_hint,
    )
}

pub(crate) fn session_not_found(location: &'static str) -> SessionSearchError {
    SessionSearchError::new(
        SessionSearchErrorCode::SessionSearchSessionNotFound,
        "target session is not stored in the session-search index",
        "existing indexed session_id",
        "session not found",
        location,
        "index the session before calling search_session",
    )
}

pub(crate) fn into_harness_error(err: SessionSearchError) -> HarnessError {
    let code = match err.code {
        SessionSearchErrorCode::SessionSearchClosed => ErrorCode::InvalidState,
        SessionSearchErrorCode::SessionSearchInvalidConfig
        | SessionSearchErrorCode::SessionSearchInvalidFilter
        | SessionSearchErrorCode::SessionSearchInvalidLimit
        | SessionSearchErrorCode::SessionSearchInvalidQuery => ErrorCode::InvalidInput,
        SessionSearchErrorCode::SessionSearchSessionNotFound => ErrorCode::NotFound,
        SessionSearchErrorCode::SessionSearchAborted
        | SessionSearchErrorCode::SessionSearchDisabled
        | SessionSearchErrorCode::SessionSearchIndexFailed
        | SessionSearchErrorCode::SessionSearchSourceUnavailable => ErrorCode::IoError,
    };
    HarnessError::new(code, err.expected, err.found, err.location, err.fix_hint)
}
