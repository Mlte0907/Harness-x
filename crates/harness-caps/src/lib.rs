//! `harness-caps` — Capability model, deny-by-default `CapabilityGate`, `HostCaps` traits,
//! DSH approval primitives, and deterministic in-memory `SimHost`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:57-73,127-346` (`ApprovalPolicy`,
//!     `ApprovalRequest`, `ApprovalService`: policy-before-answerers, fail-closed semantics)
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts:17-92` (`ApprovalRequestId`,
//!     `ApprovalOutcome`, paired `approval/asked` + `approval/decided` audit contract, answerer chain)
//!   - `upstream/dsh/packages/interaction/permission-presets/src/types.ts:15-41` & `index.ts:3,69-74,211-226`
//!     (`PresetOption`, `PermissionCatalog`, `PermissionSelection`, reserved-key & default validation)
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

#![forbid(unsafe_code)]

pub mod approval;
pub mod gate;
pub mod host;
pub mod live;
pub mod permission_presets;
pub mod sim;

pub use approval::{
    AnswererReply, ApprovalAnswerer, ApprovalAuditEvent, ApprovalLogSink, ApprovalOutcome,
    ApprovalPolicy, ApprovalRequest, ApprovalRequestError, ApprovalRequestId, ApprovalService,
    FnApprovalAnswerer, FnApprovalSink, MemoryApprovalSink,
};
pub use gate::{Cap, CapabilityGate, Grant};
pub use host::{ClockCap, FsCap, HostCaps, ProcessCap, ProcessOutput, ProcessSpec};
pub use live::{
    LiveHost, LiveHostConfig, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_PROCESS_TIMEOUT_MS,
};
pub use permission_presets::{
    PermissionCatalog, PermissionSelection, PresetOption, AUTO_PRESET, CUSTOM_PRESET,
};
pub use sim::SimHost;
