//! `harness-types` — Branded IDs, structured errors, and validated relative paths.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/brand/src/index.ts` (`Branded<B>`, `brandString`)
//!   - `upstream/dsh/packages/core/session/src/types.ts` (`SessionId`)
//!   - `upstream/dsh/packages/core/agent-loop/src/inbox.ts` (`MessageId` import from `@deepseek-ai/dsh-llm`)
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts` (`ToolCallId` import from `@deepseek-ai/dsh-llm/types`)
//!   - `upstream/dsh/packages/util/error/src/index.ts` (`HarnessError`, `readonly code: string`)
//!   - `upstream/dsh/packages/util/workspace-path/src/index.ts` (`isAbsoluteWorkspacePath`, `relativeDirectoryUnder`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt` & `upstream/blood-guide/traps.txt` (structured diagnostic codes & fix hints)
//!   - `upstream/blood-guide/style.txt` (making invalid states unrepresentable; `as_`/`into_`/`new` naming)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured machine-readable error fields)
//! - **Own design (`own-design`)**:
//!   - Runtime non-empty validation on `SessionId`/`MessageId`/`ToolCallId` constructors (DSH `brandString` is compile-time-only; Rust newtype enforces non-empty invariant at construction).
//!   - `ErrorCode` enum registry and `HarnessError { code, expected, found, location, fix_hint }` struct (extends DSH's `code: string` + `message` with Blood-style machine-readable diagnostic fields per `AGENTS.md` §6).
//!   - `SafePath` validated relative-path newtype (lifts DSH `workspace-path` checks into a construction-validated Rust type for `FsCap` safety).

#![forbid(unsafe_code)]

pub mod error;
pub mod id;
pub mod json;
pub mod path;

pub use error::{ErrorCode, HarnessError};
pub use id::{MessageId, SessionId, ToolCallId};
pub use json::{
    encode_json_with_options, json_escape, parse_json_with_limits, push_checked_json,
    push_escaped_json, write_json_value, JsonEncodeOptions, JsonError, JsonErrorKind, JsonLimits,
    JsonValue, DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_JSON_NODES,
};
pub use path::SafePath;
