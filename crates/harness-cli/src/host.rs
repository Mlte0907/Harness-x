//! Host-layer re-exports (`LiveHost`, `LiveHostConfig`) kept strictly at the CLI/caps host
//! boundary so `harness-core` retains zero direct filesystem, clock, or subprocess I/O
//! (Invariant #3).
//!
//! Provenance:
//! - Blood: `upstream/blood-guide/effects.txt:5-23` (`provide { std.sys.Host }` at roots only).
//! - Docs: `docs/blood-design.md` §2 & `AGENTS.md` §4 Invariant #3.

pub use harness_caps::{
    LiveHost, LiveHostConfig, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_PROCESS_TIMEOUT_MS,
};
