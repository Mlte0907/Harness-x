//! Thin bounded JSON wrapper over [`harness_types::json`] for `harness-action-cards`
//! (`docs/tasks/M2-batch23.yaml` M2-056 / batch22 A1).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/types.ts:9` (`ActionCardFields`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:68-71` (`parsedJson`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:182` (`JSON.stringify(updates)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded recursion depth, node/byte DoS caps)
//!   - `AGENTS.md` §6 (structured error mapping preserving `ActionCardErrorCode`)

use harness_types::{
    encode_json_with_options, parse_json_with_limits, push_checked_json, write_json_value,
    JsonEncodeOptions, JsonError, JsonErrorKind, JsonLimits,
};

use crate::error::{ActionCardError, ActionCardErrorCode};

/// Pure-`std` JSON value with redacted `Debug` (re-exported from `harness-types`).
pub use harness_types::JsonValue;

/// Maximum JSON container nesting depth accepted during parsing and encoding (Bar v2).
pub const MAX_JSON_DEPTH: usize = 32;

/// Maximum total JSON nodes (scalars + container entries) accepted per document (DoS cap).
pub const MAX_JSON_NODES: usize = 16_384;

/// Maximum JSON document byte length accepted by `parse_json` / `encode_json` (DoS cap).
pub const MAX_JSON_BYTES: usize = 262_144;

const ACTION_CARD_LIMITS: JsonLimits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_JSON_BYTES);

fn map_json_err(err: JsonError, location: &'static str) -> ActionCardError {
    let code = match err.kind {
        JsonErrorKind::ByteLimitExceeded { .. } | JsonErrorKind::NodeLimitExceeded { .. } => {
            ActionCardErrorCode::LimitExceeded
        }
        JsonErrorKind::DepthLimitExceeded { .. } => ActionCardErrorCode::JsonDepthExceeded,
        JsonErrorKind::Syntax { .. }
        | JsonErrorKind::DuplicateKey { .. }
        | JsonErrorKind::NonFiniteFloat => {
            ActionCardErrorCode::InvalidJson
        }
    };
    ActionCardError::new(
        code,
        err.message,
        err.expected,
        err.found,
        location,
        err.fix_hint,
    )
}

/// Parse an RFC-8259 JSON document with bounded depth, node count, and byte length.
pub fn parse_json(input: &str) -> Result<JsonValue, ActionCardError> {
    parse_json_with_limits(input, ACTION_CARD_LIMITS)
        .map_err(|e| map_json_err(e, "harness-action-cards::json::parse_json (projection.ts:68)"))
}

/// Serialize a [`JsonValue`] to compact UTF-8 JSON with depth and byte caps.
pub fn encode_json(value: &JsonValue, max_bytes: usize) -> Result<String, ActionCardError> {
    encode_json_with_options(value, JsonEncodeOptions::new(MAX_JSON_DEPTH, max_bytes))
        .map_err(|e| map_json_err(e, "harness-action-cards::json::encode_json (index.ts:182)"))
}

pub(crate) fn push_checked(
    out: &mut String,
    piece: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), ActionCardError> {
    push_checked_json(out, piece, max_bytes).map_err(|e| map_json_err(e, location))
}

pub(crate) fn write_value(
    value: &JsonValue,
    depth: usize,
    max_bytes: usize,
    out: &mut String,
    location: &'static str,
) -> Result<(), ActionCardError> {
    write_json_value(
        value,
        depth,
        JsonEncodeOptions::new(MAX_JSON_DEPTH, max_bytes),
        out,
    )
    .map_err(|e| map_json_err(e, location))
}
