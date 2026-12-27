//! `harness-caps` — Capability model, deny-by-default `CapabilityGate`, `HostCaps` traits,
//! DSH approval primitives, and deterministic in-memory `SimHost`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts` (`ApprovalPolicy`: `'ask' | 'never'`, fail-closed semantics)
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts` (`ApprovalOutcome`: `'allowed-once' | 'rejected' | 'cancelled' | 'unavailable'`)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/index.ts` & `types.ts` (permission presets / fail-closed policy composition)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-19,28-30` (`caps`: `.Fs .Net .Process .Env .Stdio .Tty .Clock .Random .Db .Scheduler` or `[]`; `Grant { via, caps }`)
//!   - `upstream/blood-guide/effects.txt:5-23` (`needs`/`provide` capability injection, `Clock.Fixed`)
//!   - `upstream/blood-guide/testing.txt:23-29` (`MemFs`, `Clock.Test` / `Clock.TestControl`)
//!   - `~/.blood/toolchains/v0.0.23/share/skill/SKILL.md` (`std.sys.Fs` / `Process` / `MemFs` signatures)
//!   - `docs/blood-design.md` §1, §2, §6
//! - **Own design (`own-design`)**:
//!   - Fine-grained Rust `FsCap` / `ClockCap` / `ProcessCap` traits (`Send + Sync`) aggregated into `HostCaps` (enforcing Invariant #3: zero ambient side effects in core).
//!   - `CapabilityGate` runtime deny-by-default checker returning `HarnessError { code: ErrorCode::CapabilityDenied, .. }` (bridges Blood compile-time `caps`/`Grant` to Rust runtime plugin/tool enforcement per Invariant #2).
//!   - `SimHost` thread-safe in-memory `HostCaps` combining virtual FS, controllable virtual clock, recorded/programmable process execution, and optional `CapabilityGate` enforcement.

pub mod approval;
pub mod gate;
pub mod host;
pub mod sim;

pub use approval::{ApprovalOutcome, ApprovalPolicy};
pub use gate::{Cap, CapabilityGate, Grant};
pub use host::{ClockCap, FsCap, HostCaps, ProcessCap, ProcessOutput, ProcessSpec};
pub use sim::SimHost;
