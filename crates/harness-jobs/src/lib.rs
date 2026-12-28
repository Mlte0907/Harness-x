//! `harness-jobs` — Pure-`std` background-job capability seam, local registry/ring/pump/events
//! pure logic, and `tool-jobs` validation & rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs/src/brand.ts:1-18`
//!   - `upstream/dsh/packages/jobs/jobs/src/error.ts:1-41`
//!   - `upstream/dsh/packages/jobs/jobs/src/view.ts:1-107`
//!   - `upstream/dsh/packages/jobs/jobs/src/types.ts:1-325`
//!   - `upstream/dsh/packages/jobs/jobs/src/index.ts:1-208`
//!   - `upstream/dsh/packages/jobs/jobs-local/src/ring.ts:1-113`
//!   - `upstream/dsh/packages/jobs/jobs-local/src/pump.ts:1-106`
//!   - `upstream/dsh/packages/jobs/jobs-local/src/events.ts:1-102`
//!   - `upstream/dsh/packages/jobs/jobs-local/src/index.ts:1-742`
//!   - `upstream/dsh/packages/jobs/tool-jobs/src/render.ts:1-84`
//!   - `upstream/dsh/packages/jobs/tool-jobs/src/index.ts:1-599`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only `JobLifecycleRecord` log for `job/registered` &
//!     `job/settled`)
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps = []`
//!     by default for pure in-memory job controls; explicit session ownership isolation)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     injected clock closure, zero real process/PTY I/O)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     consuming `ControllerRegistration`, `JobEventSubscription`, `JobPump::finish`)
//!   - `AGENTS.md` §6 (structured five-field `JobError`)
//! - **Deferred Scope (recorded in `docs/tasks/M2-batch12.yaml`)**:
//!   - Real subprocess/PTY producer live wiring, async `wait()` timer/AbortSignal wiring, and
//!     full Workspace archive admission (`archive-admission.ts`).

#![forbid(unsafe_code)]

pub mod error;
pub mod events;
pub mod pump;
pub mod registry;
pub mod ring;
pub mod tools;
pub mod types;

pub use error::{JobError, JobErrorCode};
pub use events::{JobEventHub, JobEventListener, JobEventSubscription};
pub use pump::{JobPump, PumpSink};
pub use registry::{
    ControllerRegistration, JobStarterHandle, LocalJobRegistry, LocalJobRegistryConfig,
    DEFAULT_MAX_CONCURRENT_JOBS_PER_OWNER, DEFAULT_PUMP_POLL_MS, DEFAULT_RETAIN_BYTES,
    DEFAULT_SETTLED_RETAIN_BYTES,
};
pub use ring::{utf8_tail, OutputRing};
pub use tools::{
    fit_completion_notice, fit_with_suffix, inline_completion_notice, job_detail, job_kill_tool,
    job_list_tool, job_output_tool, public_job, read_body, render_job_kill, render_job_list,
    render_job_output, render_model_delta, retain_head, retain_tail, status_line,
    validate_job_id_arg, validate_wait_timeout_arg, CompletionDelivery, JobsToolContext,
    PublicJobSnapshot, ToolJobsConfig, DEFAULT_INLINE_OUTPUT_BYTES, DEFAULT_MAX_WAIT_TIMEOUT_MS,
    DEFAULT_WAIT_TIMEOUT_MS,
};
pub use types::{
    JobAppendOptions, JobChannel, JobChunk, JobEvent, JobEventFilter, JobHooks, JobId,
    JobKillOutcome, JobLifecycleRecord, JobOutcome, JobOutputCoordinates, JobOutputRead,
    JobOutputSource, JobRead, JobRegisteredData, JobSettleCause, JobSettledData, JobSourceRead,
    JobStartSpec, JobStatus, JobTerminalStatus, JobToolCall, JobView,
};
