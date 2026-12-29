//! Thin bounded JSON wrapper over [`harness_types::json`] for LSP framing and protocol
//! translation (`docs/tasks/M2-batch23.yaml` M2-056 / batch22 A1).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/framing.ts:22,82` (`JSON.stringify` / `JSON.parse`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/translate.ts:107-250` (untrusted JSON wire shapes)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (recursion depth cap, element/byte DoS caps)
//!   - `AGENTS.md` §6 (structured error mapping preserving `LspErrorCode`)

use harness_types::{
    encode_json_with_options, parse_json_with_limits, JsonEncodeOptions, JsonError, JsonErrorKind,
    JsonLimits,
};

use crate::error::{LspError, LspErrorCode};

/// Pure-`std` JSON value with redacted `Debug` (type alias of [`harness_types::JsonValue`]
/// preserving the public `LspJson` API).
pub type LspJson = harness_types::JsonValue;

/// Maximum JSON container nesting depth accepted during parsing and encoding (Bar v2 recursion cap).
pub const MAX_JSON_DEPTH: usize = 64;

/// Maximum total JSON nodes (scalars + container entries) accepted per document (DoS cap).
pub const MAX_JSON_NODES: usize = 65_536;

/// Maximum serialized/parsed JSON document size in bytes (matches `DEFAULT_MAX_MESSAGE_BYTES`).
pub const MAX_JSON_BYTES: usize = 16_000_000;

const LSP_LIMITS: JsonLimits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_JSON_BYTES);

fn map_json_err(err: JsonError, location: &'static str) -> LspError {
    let code = match err.kind {
        JsonErrorKind::ByteLimitExceeded { .. } => LspErrorCode::LspMessageTooLarge,
        JsonErrorKind::DepthLimitExceeded { .. }
        | JsonErrorKind::NodeLimitExceeded { .. }
        | JsonErrorKind::Syntax { .. }
        | JsonErrorKind::DuplicateKey { .. }
        | JsonErrorKind::NonFiniteFloat => LspErrorCode::LspProtocolError,
    };
    LspError::new(
        code,
        err.message,
        err.expected,
        err.found,
        location,
        err.fix_hint,
    )
}

/// Parse an RFC-8259 JSON document with bounded depth, node count, and byte length.
pub fn parse_json(input: &str) -> Result<LspJson, LspError> {
    parse_json_with_limits(input, LSP_LIMITS).map_err(|e| {
        map_json_err(
            e,
            "harness-lsp::json::parse_json (upstream: lsp-stdio/src/framing.ts:82)",
        )
    })
}

/// Serialize an [`LspJson`] value to compact UTF-8 JSON with depth and byte caps.
pub fn encode_json(value: &LspJson, max_bytes: usize) -> Result<String, LspError> {
    let options = JsonEncodeOptions::new(MAX_JSON_DEPTH, max_bytes).with_float_decimal_point(true);
    encode_json_with_options(value, options).map_err(|e| {
        map_json_err(
            e,
            "harness-lsp::json::encode_json (upstream: lsp-stdio/src/framing.ts:22)",
        )
    })
}
