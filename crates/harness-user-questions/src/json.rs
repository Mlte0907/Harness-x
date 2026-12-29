//! Thin bounded JSON wrapper over [`harness_types::json`] for `harness-user-questions`
//! (`docs/tasks/M2-batch23.yaml` M2-056 / batch22 A1).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/projection.ts:135-192`
//!     (`questionsOf`, `isPendingResult`, `answerBatchOf`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/index.ts:233-236`
//!     (`JSON.stringify({ kind: 'answer_to_pending_question', ... })`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded recursion depth, node/byte DoS caps)
//!   - `AGENTS.md` §6 (structured error mapping preserving `UserQuestionErrorCode`)

use harness_types::{
    parse_json_with_limits, push_checked_json, push_escaped_json, JsonError, JsonErrorKind,
    JsonLimits,
};

use crate::error::{UserQuestionError, UserQuestionErrorCode};

/// Pure-`std` JSON value with redacted `Debug` (re-exported from `harness-types`).
pub use harness_types::JsonValue;

/// Maximum JSON container nesting depth accepted during parsing and encoding (Bar v2).
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum total JSON nodes accepted per document (DoS cap).
pub const MAX_JSON_NODES: usize = 16_384;

/// Maximum JSON document byte length accepted by `parse_json` / `encode_json` (DoS cap).
pub const MAX_JSON_BYTES: usize = 262_144;

const USER_QUESTION_LIMITS: JsonLimits =
    JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_JSON_BYTES);

fn map_json_err(err: JsonError, location: &'static str) -> UserQuestionError {
    let code = match err.kind {
        JsonErrorKind::ByteLimitExceeded { .. }
        | JsonErrorKind::DepthLimitExceeded { .. }
        | JsonErrorKind::NodeLimitExceeded { .. } => UserQuestionErrorCode::LimitExceeded,
        JsonErrorKind::Syntax { .. }
        | JsonErrorKind::DuplicateKey { .. }
        | JsonErrorKind::NonFiniteFloat => {
            UserQuestionErrorCode::InvalidProjectionState
        }
    };
    UserQuestionError::new(
        code,
        err.message,
        err.expected,
        err.found,
        location,
        err.fix_hint,
    )
}

/// Parse an RFC-8259 JSON document with bounded depth, node count, and byte length.
pub fn parse_json(input: &str) -> Result<JsonValue, UserQuestionError> {
    parse_json_with_limits(input, USER_QUESTION_LIMITS).map_err(|e| {
        map_json_err(
            e,
            "harness-user-questions::json::parse_json (projection.ts:138)",
        )
    })
}

pub(crate) fn push_checked(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), UserQuestionError> {
    push_checked_json(out, piece, max_bytes).map_err(|e| map_json_err(e, location))
}

pub(crate) fn push_escaped(
    out: &mut String,
    value: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), UserQuestionError> {
    push_escaped_json(out, value, max_bytes).map_err(|e| map_json_err(e, location))
}
