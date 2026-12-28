//! `harness-log` — Append-only Session Log, JSONL persistence via `FsCap`, and Typestate `ActiveSession`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/session/src/types.ts` (`SessionEvent`, `SessionEventMap`, `SessionSeq`, `time` Unix epoch ms)
//!   - `upstream/dsh/packages/core/session/src/session.ts` (`Session.append`, `seq = log.length` contiguity contract, `readEvents`)
//!   - `upstream/dsh/packages/core/session/src/store.ts` (`SessionStore` lifecycle)
//!   - `upstream/dsh/packages/core/session/src/known-event-types.ts` (`KNOWN_SESSION_EVENT_TYPES`)
//!   - `upstream/dsh/packages/session/README.md` & `upstream/dsh/packages/session/session-persistence-jsonl/src/format.ts` (JSONL append-only format)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:39-45` (`linear` types must be explicitly consumed once; `linear_not_consumed`)
//!   - `upstream/blood-guide/effects.txt:5-23` (`needs { std.sys.Fs }` — JSONL log depends on `FsCap`, zero direct `std::fs`)
//!   - `upstream/blood-guide/style.txt:36-46` (make illegal states unrepresentable)
//!   - `docs/blood-design.md` §3 (Invariant #1: Model-Visible Means Logged) & §4 (Invariant #4: Explicit Resource Consumption)
//! - **Own design (`own-design`)**:
//!   - M0 6-variant closed `SessionEvent` enum (`SessionStarted` / `MessageAppended` / `ToolCallRecorded` / `ApprovalRecorded` / `SessionClosed` / `SessionAborted`) with contiguous monotonic `seq: u64` (DSH full 66-type `SessionEventMap`, `SessionHeader`, and `surfaceOp` are deferred to M1/M2; see `known_differences`).
//!   - `AppendOnlyLog` trait exposing only `append` / `replay` / `next_seq` (no update/delete API) plus `MemoryLog` and `JsonlLog<F: FsCap>` (pure `std` RFC-8259 JSONL codec, zero external dependencies, zero direct `std::fs`).
//!   - Typestate `ActiveSession<L, C>` (`#[must_use]`, consuming `finish(self)` / `abort(self)` -> `ClosedSession<L>`, `Drop` `debug_assert!` catching silent drops in debug/test builds).

#![forbid(unsafe_code)]

mod codec;
pub mod event;
pub mod log;
pub mod session;

pub use event::SessionEvent;
pub use log::{AppendOnlyLog, JsonlLog, MemoryLog};
pub use session::{ActiveSession, ClosedSession, SessionTermination};
