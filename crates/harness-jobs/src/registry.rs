//! Pure-`std` process-local background job registry: controller scoping, owner isolation,
//! concurrency limits, bounded output rings, pull-source pumping, settlement state machine,
//! and append-only lifecycle audit log.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/jobs/src/index.ts:1-208` (`JobRegistry` contract)
//!   - `upstream/dsh/packages/jobs/jobs-local/src/index.ts:1-742` (`LocalJobRegistry`, `start`,
//!     `list`, `get`, `read`, `readAt`, `kill`, `detach`, `remove`, `attachController`, `settle`,
//!     `disposeOwned`, `disposeAll`, `cancelForTeardown`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §4 Invariant #1 (append-only `JobLifecycleRecord` log for `job/registered` &
//!     `job/settled`)
//!   - `AGENTS.md` §4 Invariant #2 (session isolation fence `JOB_FOREIGN_SESSION` + controller gate)
//!   - `AGENTS.md` §4 Invariant #3 (injected clock closure, zero `SystemTime::now()`, zero real
//!     process/PTY I/O)
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`ControllerRegistration`] with consuming `detach(self)`)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_types::SessionId;

use crate::error::{JobError, JobErrorCode};
use crate::events::{JobEventHub, JobEventListener, JobEventSubscription};
use crate::pump::{JobPump, PumpSink};
use crate::ring::OutputRing;
use crate::types::{
    JobAppendOptions, JobEvent, JobEventFilter, JobHooks, JobId, JobKillOutcome,
    JobLifecycleRecord, JobOutcome, JobOutputCoordinates, JobOutputRead, JobOutputSource, JobRead,
    JobRegisteredData, JobSettleCause, JobSettledData, JobStartSpec, JobStatus, JobTerminalStatus,
    JobToolCall, JobView,
};

/// Default maximum active jobs (`running` + `stopping`) per exact owner (`jobs-local/src/index.ts:35`).
pub const DEFAULT_MAX_CONCURRENT_JOBS_PER_OWNER: usize = 10;
/// Default live ring retention in UTF-8 bytes (`jobs-local/src/index.ts:38`).
pub const DEFAULT_RETAIN_BYTES: usize = 256 * 1024;
/// Default settled ring retention in UTF-8 bytes (`jobs-local/src/index.ts:41`).
pub const DEFAULT_SETTLED_RETAIN_BYTES: usize = 16 * 1024;
/// Default pull-source poll interval in milliseconds (`jobs-local/src/index.ts:44`).
pub const DEFAULT_PUMP_POLL_MS: u64 = 150;

/// Configuration for [`LocalJobRegistry`] (`jobs-local/src/index.ts:47-63`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalJobRegistryConfig {
    pub max_concurrent_jobs_per_owner: usize,
    pub retain_bytes: usize,
    pub settled_retain_bytes: usize,
    pub pump_poll_ms: u64,
}

impl Default for LocalJobRegistryConfig {
    fn default() -> Self {
        Self {
            max_concurrent_jobs_per_owner: DEFAULT_MAX_CONCURRENT_JOBS_PER_OWNER,
            retain_bytes: DEFAULT_RETAIN_BYTES,
            settled_retain_bytes: DEFAULT_SETTLED_RETAIN_BYTES,
            pump_poll_ms: DEFAULT_PUMP_POLL_MS,
        }
    }
}

impl LocalJobRegistryConfig {
    pub fn validate(&self) -> Result<(), JobError> {
        let location = "harness-jobs::registry::LocalJobRegistryConfig::validate (upstream: packages/jobs/jobs-local/src/index.ts:141-162)";
        if self.max_concurrent_jobs_per_owner < 1 {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "max_concurrent_jobs_per_owner >= 1",
                "max_concurrent_jobs_per_owner == 0",
                location,
                "set max_concurrent_jobs_per_owner to at least 1",
            ));
        }
        if self.retain_bytes < 1 {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "retain_bytes >= 1",
                "retain_bytes == 0",
                location,
                "set retain_bytes to at least 1",
            ));
        }
        if self.settled_retain_bytes < 1 {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "settled_retain_bytes >= 1",
                "settled_retain_bytes == 0",
                location,
                "set settled_retain_bytes to at least 1",
            ));
        }
        if self.pump_poll_ms < 1 {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "pump_poll_ms >= 1",
                "pump_poll_ms == 0",
                location,
                "set pump_poll_ms to at least 1",
            ));
        }
        Ok(())
    }
}

/// Producer face handed to the starter closure (`jobs/src/types.ts:144-161`).
///
/// Writes performed during `starter` are staged into the job's ring and progress line before
/// the registration commit; writes after settlement are dropped cleanly without throwing.
pub struct JobStarterHandle {
    id: JobId,
    ring: OutputRing,
    retain_bytes: usize,
    progress: Option<String>,
}

impl JobStarterHandle {
    pub fn id(&self) -> &JobId {
        &self.id
    }

    pub fn append(&mut self, text: &str, options: Option<JobAppendOptions>) -> bool {
        self.ring.append(text, options, self.retain_bytes)
    }

    pub fn update_progress(&mut self, line: impl Into<String>) {
        self.progress = Some(line.into());
    }
}

/// Explicit controller registration handle (`jobs/src/index.ts:199-205`, Invariant #4).
#[must_use = "hold or explicitly call `.detach()` to unregister the job controller"]
pub struct ControllerRegistration {
    token: u64,
    registry: Arc<LocalJobRegistry>,
    detached: bool,
}

impl std::fmt::Debug for ControllerRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControllerRegistration")
            .field("token", &self.token)
            .field("detached", &self.detached)
            .finish()
    }
}

impl ControllerRegistration {
    /// Explicitly detach this controller.
    pub fn detach(mut self) {
        self.detached = true;
        self.registry.detach_controller(self.token);
    }
}

/// A5 (batch12 Advisory) Drop backstop: forgetting `detach()` must not leak a
/// controller registration forever. Explicit consuming `detach(self)` stays
/// the preferred path (Invariant #4); Drop only unregisters and never panics
/// (poison-tolerant lock in `detach_controller`).
impl Drop for ControllerRegistration {
    fn drop(&mut self) {
        if !self.detached {
            self.registry.detach_controller(self.token);
        }
    }
}

struct ControllerEntry {
    _name: String,
    /// `None` means global controller (serves every owner); `Some(scope)` serves that scope only.
    scope: Option<String>,
}

struct LiveOwnerEntry {
    scope: Option<String>,
}

struct TrackedJob {
    id: JobId,
    tool_call: Option<JobToolCall>,
    kind: String,
    label: String,
    description: Option<String>,
    attached: bool,
    output_limit_bytes: Option<usize>,
    owner: Option<SessionId>,
    owner_scope: Option<String>,
    hooks: Arc<dyn JobHooks>,
    status: JobStatus,
    ring: OutputRing,
    model_cursor: usize,
    result_delivered: bool,
    progress: Option<String>,
    detail: Option<String>,
    exit_code: Option<i32>,
    result: Option<String>,
    started_at: u64,
    finished_at: Option<u64>,
    kill_reason: Option<String>,
    settle_cause: Option<JobSettleCause>,
    pump: Option<JobPump>,
    spill_paths: Vec<Option<String>>,
}

struct RegistryInner {
    config: LocalJobRegistryConfig,
    owner_registry_available: bool,
    live_owners: BTreeMap<SessionId, LiveOwnerEntry>,
    controllers: BTreeMap<u64, ControllerEntry>,
    next_controller_token: u64,
    next_job_seq: u64,
    jobs: BTreeMap<JobId, TrackedJob>,
    order: Vec<JobId>,
    lifecycle_log: Vec<JobLifecycleRecord>,
    warnings: Vec<String>,
}

/// Pure-`std` in-memory background job registry (`jobs-local/src/index.ts:140-742`).
pub struct LocalJobRegistry {
    inner: Mutex<RegistryInner>,
    events: Arc<JobEventHub>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl std::fmt::Debug for LocalJobRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self.inner.lock().map(|g| g.jobs.len()).unwrap_or(0);
        f.debug_struct("LocalJobRegistry")
            .field("job_count", &count)
            .finish()
    }
}

impl LocalJobRegistry {
    /// Create a registry with an injected deterministic epoch-ms clock (`AGENTS.md` §4 Invariant #3).
    pub fn new(
        config: LocalJobRegistryConfig,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Result<Arc<Self>, JobError> {
        config.validate()?;
        Ok(Arc::new(Self {
            inner: Mutex::new(RegistryInner {
                config,
                owner_registry_available: true,
                live_owners: BTreeMap::new(),
                controllers: BTreeMap::new(),
                next_controller_token: 0,
                next_job_seq: 0,
                jobs: BTreeMap::new(),
                order: Vec::new(),
                lifecycle_log: Vec::new(),
                warnings: Vec::new(),
            }),
            events: Arc::new(JobEventHub::new()),
            clock,
        }))
    }

    /// Access the underlying [`JobEventHub`].
    pub fn events(&self) -> &Arc<JobEventHub> {
        &self.events
    }

    /// Subscribe to lifecycle/output events.
    pub fn subscribe(
        &self,
        filter: JobEventFilter,
        listener: JobEventListener,
    ) -> JobEventSubscription {
        self.events.subscribe(filter, listener)
    }

    /// Snapshot append-only `job/registered` and `job/settled` lifecycle records (Invariant #1).
    pub fn lifecycle_log(&self) -> Vec<JobLifecycleRecord> {
        self.inner
            .lock()
            .expect("LocalJobRegistry mutex poisoned")
            .lifecycle_log
            .clone()
    }

    /// Snapshot contained warnings (e.g. post-settlement appends or source failures).
    pub fn warnings(&self) -> Vec<String> {
        self.inner
            .lock()
            .expect("LocalJobRegistry mutex poisoned")
            .warnings
            .clone()
    }

    /// Toggle whether the host agent registry is composed (for `JOB_OWNER_REGISTRY_UNAVAILABLE` testing).
    pub fn set_owner_registry_available(&self, available: bool) {
        self.inner
            .lock()
            .expect("LocalJobRegistry mutex poisoned")
            .owner_registry_available = available;
    }

    /// Register a live owning session (optionally under a scope label).
    pub fn register_live_owner(&self, owner: SessionId, scope: Option<String>) {
        self.inner
            .lock()
            .expect("LocalJobRegistry mutex poisoned")
            .live_owners
            .insert(owner, LiveOwnerEntry { scope });
    }

    /// Remove a live owning session from the live table (without disposing; call `dispose_owned`
    /// to cancel and drop its jobs).
    pub fn unregister_live_owner(&self, owner: &SessionId) -> bool {
        self.inner
            .lock()
            .expect("LocalJobRegistry mutex poisoned")
            .live_owners
            .remove(owner)
            .is_some()
    }

    /// Attach a global or scoped job controller (`jobs-local/src/index.ts:343-350`).
    pub fn attach_controller(
        self: &Arc<Self>,
        name: impl Into<String>,
        scope: Option<String>,
    ) -> ControllerRegistration {
        let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
        g.next_controller_token = g.next_controller_token.saturating_add(1);
        let token = g.next_controller_token;
        g.controllers.insert(
            token,
            ControllerEntry {
                _name: name.into(),
                scope,
            },
        );
        ControllerRegistration {
            token,
            registry: Arc::clone(self),
            detached: false,
        }
    }

    fn detach_controller(&self, token: u64) {
        // Poison-tolerant: called from Drop, must never panic. If the mutex is
        // poisoned the registry is already fail-closed elsewhere; unregistering
        // is best-effort here.
        if let Ok(mut g) = self.inner.lock() {
            g.controllers.remove(&token);
        }
    }

    /// Preflight access, controller coverage, validation, and concurrency limit, then run `starter`
    /// and atomically commit the job (`jobs-local/src/index.ts:207-299`).
    pub fn start<F>(
        &self,
        spec: JobStartSpec,
        sources: Vec<Box<dyn JobOutputSource>>,
        starter: F,
    ) -> Result<JobId, JobError>
    where
        F: FnOnce(&mut JobStarterHandle) -> Result<Arc<dyn JobHooks>, JobError>,
    {
        let location = "harness-jobs::registry::LocalJobRegistry::start (upstream: packages/jobs/jobs-local/src/index.ts:207-299)";

        // Phase 1: preflight under lock
        let (owner_scope, id, retain_bytes) = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let owner_scope = match &spec.owner {
                None => None,
                Some(owner_id) => {
                    if !g.owner_registry_available {
                        return Err(JobError::new(
                            JobErrorCode::JobOwnerRegistryUnavailable,
                            "composed agent registry for owned job",
                            "background job ownership requires the agent registry",
                            location,
                            "register owners or start an unowned job",
                        ));
                    }
                    let entry = g.live_owners.get(owner_id).ok_or_else(|| {
                        JobError::new(
                            JobErrorCode::JobOwnerNotLive,
                            format!("live agent for session \"{owner_id}\""),
                            format!("session \"{owner_id}\" has no live agent"),
                            location,
                            "start owned jobs only for live agents",
                        )
                    })?;
                    entry.scope.clone()
                }
            };

            if !serves_owner(&g, owner_scope.as_deref()) {
                return Err(JobError::new(
                    JobErrorCode::JobControllerUnavailable,
                    "attached job controller serving job owner",
                    "background jobs unavailable: no job controller serves this agent",
                    location,
                    "attach a job controller before starting jobs",
                ));
            }
            if spec.kind.is_empty() {
                return Err(JobError::new(
                    JobErrorCode::JobInvalidArgument,
                    "non-empty job kind",
                    "empty job kind",
                    location,
                    "supply a non-empty producer kind such as `bash`",
                ));
            }
            if spec.label.is_empty() {
                return Err(JobError::new(
                    JobErrorCode::JobInvalidArgument,
                    "non-empty job label",
                    "empty job label",
                    location,
                    "supply a non-empty one-line job label",
                ));
            }
            if spec.output_limit_bytes == Some(0) {
                return Err(JobError::new(
                    JobErrorCode::JobInvalidArgument,
                    "positive output_limit_bytes",
                    "output_limit_bytes == 0",
                    location,
                    "omit output_limit_bytes or pass a positive byte count",
                ));
            }

            let active = active_job_count(&g, spec.owner.as_ref());
            if active >= g.config.max_concurrent_jobs_per_owner {
                return Err(JobError::new(
                    JobErrorCode::JobLimitReached,
                    format!("active jobs < {}", g.config.max_concurrent_jobs_per_owner),
                    format!(
                        "background job limit reached for this owner (limit: {})",
                        g.config.max_concurrent_jobs_per_owner
                    ),
                    location,
                    "kill an unneeded job or wait for settlement before retrying",
                ));
            }

            let id = loop {
                // A5: checked_add fail-closed — saturating would reissue the
                // same id forever once the sequence space is exhausted.
                g.next_job_seq = g.next_job_seq.checked_add(1).ok_or_else(|| {
                    JobError::new(
                        JobErrorCode::JobLimitReached,
                        "job id sequence space (next_job_seq < u64::MAX)",
                        "next_job_seq exhausted at u64::MAX",
                        location,
                        "start a new registry/session; job ids are not reused",
                    )
                })?;
                let candidate =
                    JobId::new(format!("{}-{:016x}", spec.kind, g.next_job_seq))?;
                if !g.jobs.contains_key(&candidate) {
                    break candidate;
                }
            };
            (owner_scope, id, g.config.retain_bytes)
        };

        // Phase 2: invoke starter outside lock; error leaves nothing registered (ordinal skipped).
        let mut handle = JobStarterHandle {
            id: id.clone(),
            ring: OutputRing::new(),
            retain_bytes,
            progress: None,
        };
        let hooks = starter(&mut handle)?;
        let started_at = (self.clock)();

        // Phase 3: commit job record, append durable registration record, emit `registered` BEFORE pump drain
        let (registered_view, owner_for_event, scope_for_event, has_pump) = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let description = spec
                .description
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let pump = if sources.is_empty() {
                None
            } else {
                Some(JobPump::new(sources))
            };
            let has_pump = pump.is_some();
            let job = TrackedJob {
                id: id.clone(),
                tool_call: spec.tool_call.clone(),
                kind: spec.kind.clone(),
                label: spec.label.clone(),
                description,
                attached: spec.attached,
                output_limit_bytes: spec.output_limit_bytes,
                owner: spec.owner.clone(),
                owner_scope: owner_scope.clone(),
                hooks,
                status: JobStatus::Running,
                ring: handle.ring,
                model_cursor: 0,
                result_delivered: false,
                progress: handle.progress,
                detail: None,
                exit_code: None,
                result: None,
                started_at,
                finished_at: None,
                kill_reason: None,
                settle_cause: None,
                pump,
                spill_paths: Vec::new(),
            };
            let view = project_view(&job);
            if let Some(ref owner) = job.owner {
                g.lifecycle_log.push(JobLifecycleRecord::Registered(
                    JobRegisteredData {
                        job_id: job.id.clone(),
                        owner: owner.clone(),
                        kind: job.kind.clone(),
                        label: job.label.clone(),
                        started_at,
                        tool_call: job.tool_call.clone(),
                    },
                ));
            }
            g.order.push(id.clone());
            g.jobs.insert(id.clone(), job);
            (view, spec.owner, owner_scope, has_pump)
        };

        self.events.emit(
            &JobEvent::Registered(registered_view),
            owner_for_event.as_ref(),
            scope_for_event.as_deref(),
        );

        // Initial synchronous pump drain after `registered` announcement (`jobs-local/src/index.ts:278-295`).
        if has_pump {
            self.pump_job(&id)?;
        }

        Ok(id)
    }

    /// Append one output chunk to a job's ring (`jobs-local/src/index.ts:558-570`).
    ///
    /// Appends against a settled job are logged as warnings and dropped without error.
    pub fn append_output(
        &self,
        id: &JobId,
        text: &str,
        options: Option<JobAppendOptions>,
    ) -> Result<bool, JobError> {
        let output_event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let retain_bytes = g.config.retain_bytes;
            let Some(job) = g.jobs.get_mut(id) else {
                return Err(not_found_err(id));
            };
            if job.status.is_terminal() {
                g.warnings
                    .push(format!("jobs: append to settled job {id} dropped"));
                return Ok(false);
            }
            if !job.ring.append(text, options, retain_bytes) {
                return Ok(false);
            }
            (
                JobEvent::Output {
                    id: job.id.clone(),
                    owner: job.owner.clone(),
                    total: job.ring.total(),
                },
                job.owner.clone(),
                job.owner_scope.clone(),
            )
        };
        self.events.emit(
            &output_event.0,
            output_event.1.as_ref(),
            output_event.2.as_deref(),
        );
        Ok(true)
    }

    /// Update a live job's progress line (`jobs-local/src/index.ts:606-615`).
    ///
    /// Updates against a settled job are logged as warnings and dropped without error.
    pub fn update_progress(&self, id: &JobId, line: impl Into<String>) -> Result<bool, JobError> {
        let line = line.into();
        let event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let Some(job) = g.jobs.get_mut(id) else {
                return Err(not_found_err(id));
            };
            if job.status.is_terminal() {
                g.warnings
                    .push(format!("jobs: progress update on settled job {id} dropped"));
                return Ok(false);
            }
            job.progress = Some(line);
            (
                JobEvent::Progress(project_view(job)),
                job.owner.clone(),
                job.owner_scope.clone(),
            )
        };
        self.events
            .emit(&event.0, event.1.as_ref(), event.2.as_deref());
        Ok(true)
    }

    /// Deterministically run one pull-source drain round on `id`.
    ///
    /// A4 (batch12 Advisory): the external `JobOutputSource::read` runs
    /// WITHOUT the `inner` lock (take pump out -> drain into a collecting
    /// sink -> re-lock and merge), so a slow/blocking/re-entrant source can
    /// neither stall nor deadlock the registry. Chunks drained while the job
    /// concurrently settled/was removed are dropped with a warning, matching
    /// `append_output`'s settled-job behavior.
    pub fn pump_job(&self, id: &JobId) -> Result<(), JobError> {
        // Phase 1 (locked): validate + take the pump out.
        let (mut pump, retain_bytes, prev_total) = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let retain_bytes = g.config.retain_bytes;
            let Some(job) = g.jobs.get_mut(id) else {
                return Err(not_found_err(id));
            };
            if job.status.is_terminal() {
                return Ok(());
            }
            let Some(pump) = job.pump.take() else {
                return Ok(());
            };
            (pump, retain_bytes, job.ring.total())
        };
        // Phase 2 (unlocked): external reads.
        let mut sink = CollectingSink::default();
        pump.drain_once(&mut sink);
        // Phase 3 (locked): merge + restore pump if still live.
        let output_event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            g.warnings.extend(std::mem::take(&mut sink.warnings));
            let Some(job) = g.jobs.get_mut(id) else {
                g.warnings.push(format!(
                    "jobs: pump output for removed job {id} dropped"
                ));
                return Ok(());
            };
            if job.status.is_terminal() {
                g.warnings.push(format!(
                    "jobs: pump output for settled job {id} dropped"
                ));
                return Ok(());
            }
            sink.merge_into(job, retain_bytes);
            if job.pump.is_none() {
                job.pump = Some(pump);
            }
            let new_total = job.ring.total();
            if new_total != prev_total {
                Some((
                    JobEvent::Output {
                        id: job.id.clone(),
                        owner: job.owner.clone(),
                        total: new_total,
                    },
                    job.owner.clone(),
                    job.owner_scope.clone(),
                ))
            } else {
                None
            }
        };
        if let Some((ev, owner, scope)) = output_event {
            self.events.emit(&ev, owner.as_ref(), scope.as_deref());
        }
        Ok(())
    }

    /// List caller-owned and unowned jobs in registration order (`jobs-local/src/index.ts:301-305`).
    pub fn list(&self, caller: Option<&SessionId>) -> Vec<JobView> {
        let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
        g.order
            .iter()
            .filter_map(|id| g.jobs.get(id))
            .filter(|job| job.owner.is_none() || job.owner.as_ref() == caller)
            .map(project_view)
            .collect()
    }

    /// Project one job without changing its model cursor (`jobs-local/src/index.ts:307-309`).
    pub fn get(&self, id: &JobId, caller: Option<&SessionId>) -> Result<JobView, JobError> {
        let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
        let job = expect_job(&g, id, caller)?;
        Ok(project_view(job))
    }

    /// Consume the ring from the model cursor and advance it; hands out `outcome.result` once
    /// after settlement and trims the ring to `settled_retain_bytes` (`jobs-local/src/index.ts:456-466`).
    pub fn read(&self, id: &JobId, caller: Option<&SessionId>) -> Result<JobRead, JobError> {
        let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
        let settled_cap = g.config.settled_retain_bytes;
        let job = expect_job_mut(&mut g, id, caller)?;
        let read = job.ring.read_from(job.model_cursor);
        job.model_cursor = job.ring.total();
        let result = if job.status.is_terminal() && !job.result_delivered {
            if job.result.is_some() {
                job.result_delivered = true;
            }
            job.result.clone()
        } else {
            None
        };
        if job.status.is_terminal() {
            job.ring.trim(settled_cap);
        }
        Ok(JobRead {
            chunks: read.chunks,
            lossy: read.lossy,
            result,
            job: project_view(job),
        })
    }

    /// Non-consuming observer read at an absolute byte offset (`jobs-local/src/index.ts:315-321`).
    pub fn read_at(
        &self,
        id: &JobId,
        from: usize,
        caller: Option<&SessionId>,
    ) -> Result<JobOutputRead, JobError> {
        let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
        let job = expect_job(&g, id, caller)?;
        Ok(job.ring.read_from(from))
    }

    /// Request cancellation, then transition `Running -> Stopping` (`jobs-local/src/index.ts:468-478`).
    ///
    /// Invokes `hooks.cancel(reason)` BEFORE mutating status (and outside the registry mutex), so
    /// a failing cancel leaves lifecycle state unchanged.
    pub fn kill(
        &self,
        id: &JobId,
        caller: Option<&SessionId>,
        reason: Option<&str>,
    ) -> Result<JobKillOutcome, JobError> {
        let hooks = {
            let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let job = expect_job(&g, id, caller)?;
            if job.status.is_terminal() {
                return Ok(JobKillOutcome::AlreadyFinished);
            }
            Arc::clone(&job.hooks)
        };

        hooks.cancel(reason).map_err(|err| {
            JobError::new(
                JobErrorCode::JobCancelFailed,
                "successful producer cancel()",
                format!("cancel hook for job \"{id}\" failed: {err}"),
                "harness-jobs::registry::LocalJobRegistry::kill (upstream: packages/jobs/jobs-local/src/index.ts:471)",
                "inspect producer cancel implementation",
            )
        })?;

        let stopping_event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let job = expect_job_mut(&mut g, id, caller)?;
            if job.status.is_terminal() {
                return Ok(JobKillOutcome::AlreadyFinished);
            }
            // Repeated kill on an already-stopping job refreshes kill_reason (last writer wins)
            if job.status == JobStatus::Running {
                job.status = job.status.transition(JobStatus::Stopping)?;
            }
            if let Some(r) = reason {
                job.kill_reason = Some(r.to_owned());
            }
            job.settle_cause = Some(JobSettleCause::Kill);
            (
                JobEvent::Stopping(project_view(job)),
                job.owner.clone(),
                job.owner_scope.clone(),
            )
        };
        self.events.emit(
            &stopping_event.0,
            stopping_event.1.as_ref(),
            stopping_event.2.as_deref(),
        );
        Ok(JobKillOutcome::Requested)
    }

    /// Strictly settle a live job, failing closed with `JOB_INVALID_TRANSITION` if already settled.
    ///
    /// Performs the pump's final drain before trimming the ring to
    /// `max(settled_retain_bytes, ring.total - model_cursor)` (`jobs-local/src/index.ts:624-656`).
    pub fn settle_strict(
        &self,
        id: &JobId,
        outcome: JobOutcome,
        cause_override: Option<JobSettleCause>,
        producer_reported: bool,
        awaited: bool,
    ) -> Result<JobView, JobError> {
        self.settle_impl(id, outcome, cause_override, producer_reported, awaited, true)
            .map(|opt| opt.expect("strict settle returns view on Ok"))
    }

    /// First-wins settlement (`jobs-local/src/index.ts:624`): returns `Ok(None)` if the job was
    /// already settled by an earlier teardown or producer outcome.
    pub fn settle_first_wins(
        &self,
        id: &JobId,
        outcome: JobOutcome,
        cause_override: Option<JobSettleCause>,
        producer_reported: bool,
        awaited: bool,
    ) -> Result<Option<JobView>, JobError> {
        self.settle_impl(
            id,
            outcome,
            cause_override,
            producer_reported,
            awaited,
            false,
        )
    }

    fn settle_impl(
        &self,
        id: &JobId,
        outcome: JobOutcome,
        cause_override: Option<JobSettleCause>,
        producer_reported: bool,
        awaited: bool,
        strict: bool,
    ) -> Result<Option<JobView>, JobError> {
        let finished_at = (self.clock)();
        // A4: take the pump out under the lock, run the final external drain
        // (`index.ts:296`, `pump.ts:103`) WITHOUT the lock, then re-lock,
        // re-validate (a concurrent settle/remove wins), merge, and settle.
        let taken = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let retain_bytes = g.config.retain_bytes;
            let Some(job) = g.jobs.get_mut(id) else {
                return Err(not_found_err(id));
            };
            if job.status.is_terminal() {
                if strict {
                    let _ = job.status.transition(outcome.status.to_job_status())?;
                }
                return Ok(None);
            }
            (job.pump.take(), retain_bytes)
        };
        let (pump, retain_bytes) = taken;
        let mut sink = CollectingSink::default();
        if let Some(pump) = pump {
            pump.finish(&mut sink);
        }
        let emitted = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let settled_retain_bytes = g.config.settled_retain_bytes;
            let Some(job) = g.jobs.get_mut(id) else {
                return Err(not_found_err(id));
            };
            if job.status.is_terminal() {
                // Concurrent settle won while draining unlocked; drained
                // chunks are dropped (first-wins), strict still fails closed.
                if strict {
                    let _ = job.status.transition(outcome.status.to_job_status())?;
                }
                return Ok(None);
            }
            sink.merge_into(job, retain_bytes);
            let pump_warnings = std::mem::take(&mut sink.warnings);

            let target_status = outcome.status.to_job_status();
            job.status = job.status.transition(target_status)?;

            // Merge recorded kill reason only when settled `killed` (`index.ts:631-637`).
            job.detail = if outcome.status == JobTerminalStatus::Killed {
                match (&outcome.detail, &job.kill_reason) {
                    (Some(d), Some(kr)) => Some(format!("{d}; {kr}")),
                    (None, Some(kr)) => Some(kr.clone()),
                    (Some(d), None) => Some(d.clone()),
                    (None, None) => None,
                }
            } else {
                outcome.detail.clone()
            };
            job.progress = None;
            job.exit_code = outcome.exit_code;
            job.result = outcome.result;
            job.finished_at = Some(finished_at);

            let cause = cause_override
                .or(job.settle_cause)
                .unwrap_or(JobSettleCause::Producer);

            // Preserve unconsumed model bytes on top of settled_retain_bytes (`index.ts:648`).
            let unconsumed = job.ring.total().saturating_sub(job.model_cursor);
            job.ring.trim(settled_retain_bytes.max(unconsumed));

            let view = project_view(job);
            let owner = job.owner.clone();
            let scope = job.owner_scope.clone();
            let total = job.ring.total();
            let settled_record = job.owner.as_ref().map(|o| {
                JobLifecycleRecord::Settled(JobSettledData {
                    registered: JobRegisteredData {
                        job_id: job.id.clone(),
                        owner: o.clone(),
                        kind: job.kind.clone(),
                        label: job.label.clone(),
                        started_at: job.started_at,
                        tool_call: job.tool_call.clone(),
                    },
                    finished_at,
                    status: outcome.status,
                    cause,
                    producer_reported,
                    detail: job.detail.clone(),
                })
            });

            g.warnings.extend(pump_warnings);
            if let Some(rec) = settled_record {
                g.lifecycle_log.push(rec);
            }

            (
                view,
                cause,
                JobEvent::Output {
                    id: id.clone(),
                    owner: owner.clone(),
                    total,
                },
                owner,
                scope,
            )
        };

        let (view, cause, output_ev, owner, scope) = emitted;
        self.events.emit(
            &JobEvent::Settled {
                job: view.clone(),
                cause,
                awaited,
            },
            owner.as_ref(),
            scope.as_deref(),
        );
        self.events
            .emit(&output_ev, owner.as_ref(), scope.as_deref());
        Ok(Some(view))
    }

    /// Promote an attached foreground job into the background roster (`jobs-local/src/index.ts:331-336`).
    pub fn detach(&self, id: &JobId, caller: Option<&SessionId>) -> Result<(), JobError> {
        let detached_event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let job = expect_job_mut(&mut g, id, caller)?;
            if !job.attached {
                return Ok(());
            }
            job.attached = false;
            (
                JobEvent::Detached(project_view(job)),
                job.owner.clone(),
                job.owner_scope.clone(),
            )
        };
        self.events.emit(
            &detached_event.0,
            detached_event.1.as_ref(),
            detached_event.2.as_deref(),
        );
        Ok(())
    }

    /// Drop one settled job from the visible set (`jobs-local/src/index.ts:338-341`).
    ///
    /// Rejects non-terminal jobs fail-closed with `JOB_INVALID_TRANSITION`.
    pub fn remove(&self, id: &JobId, caller: Option<&SessionId>) -> Result<(), JobError> {
        let removed_event = {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            let job = expect_job(&g, id, caller)?;
            if !job.status.is_terminal() {
                return Err(JobError::new(
                    JobErrorCode::JobInvalidTransition,
                    "settled (terminal) job before remove",
                    format!(
                        "job {id} is still {}; kill it and wait for settlement before removing it",
                        job.status
                    ),
                    "harness-jobs::registry::LocalJobRegistry::remove (upstream: packages/jobs/jobs-local/src/index.ts:339)",
                    "settle or kill the job before calling remove",
                ));
            }
            let removed = g.jobs.remove(id).expect("verified present");
            g.order.retain(|x| x != id);
            (
                JobEvent::Removed(project_view(&removed)),
                removed.owner,
                removed.owner_scope,
            )
        };
        self.events.emit(
            &removed_event.0,
            removed_event.1.as_ref(),
            removed_event.2.as_deref(),
        );
        Ok(())
    }

    /// Cancel live jobs for `owner` during teardown (force-failing throwing cancels) and drop all
    /// settled jobs owned by `owner` (`jobs-local/src/index.ts:672-739`).
    pub fn teardown_owner(&self, owner: &SessionId) -> Vec<JobId> {
        let owned_ids: Vec<JobId> = {
            let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            g.order
                .iter()
                .filter(|id| g.jobs.get(*id).is_some_and(|j| j.owner.as_ref() == Some(owner)))
                .cloned()
                .collect()
        };
        self.teardown_jobs(&owned_ids, "owner disposed");
        owned_ids
    }

    /// Cancel all live jobs during service disposal and drop settled records (`index.ts:693-739`).
    pub fn teardown_all(&self) -> Vec<JobId> {
        let all_ids: Vec<JobId> = {
            let g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            g.order.clone()
        };
        self.teardown_jobs(&all_ids, "jobs service disposed");
        all_ids
    }

    fn teardown_jobs(&self, ids: &[JobId], reason: &str) {
        for id in ids {
            let hook_info = {
                let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
                match g.jobs.get_mut(id) {
                    Some(job) if !job.status.is_terminal() => {
                        job.settle_cause = Some(JobSettleCause::Teardown);
                        Some(Arc::clone(&job.hooks))
                    }
                    _ => None,
                }
            };
            if let Some(hooks) = hook_info {
                match hooks.cancel(Some(reason)) {
                    Ok(()) => {
                        let ev = {
                            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
                            g.jobs.get_mut(id).and_then(|job| {
                                if job.status == JobStatus::Running {
                                    job.status = JobStatus::Stopping;
                                    Some((
                                        JobEvent::Stopping(project_view(job)),
                                        job.owner.clone(),
                                        job.owner_scope.clone(),
                                    ))
                                } else {
                                    None
                                }
                            })
                        };
                        if let Some((e, o, s)) = ev {
                            self.events.emit(&e, o.as_ref(), s.as_deref());
                        }
                    }
                    Err(err) => {
                        let detail = format!(
                            "cancel threw during teardown; work may be orphaned: {err}"
                        );
                        {
                            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
                            g.warnings.push(format!(
                                "jobs: cancel of {id} failed during teardown: {err}"
                            ));
                        }
                        let _ = self.settle_first_wins(
                            id,
                            JobOutcome::failed(detail),
                            Some(JobSettleCause::Teardown),
                            false,
                            false,
                        );
                    }
                }
            }
        }
        // Drop every job that is now terminal
        let mut removed_events = Vec::new();
        {
            let mut g = self.inner.lock().expect("LocalJobRegistry mutex poisoned");
            for id in ids {
                if g.jobs.get(id).is_some_and(|j| j.status.is_terminal()) {
                    if let Some(job) = g.jobs.remove(id) {
                        g.order.retain(|x| x != id);
                        removed_events.push((
                            JobEvent::Removed(project_view(&job)),
                            job.owner,
                            job.owner_scope,
                        ));
                    }
                }
            }
        }
        for (ev, owner, scope) in removed_events {
            self.events.emit(&ev, owner.as_ref(), scope.as_deref());
        }
    }
}

/// Collecting [`PumpSink`] for A4: external source reads drain into owned
/// buffers while the registry lock is released; [`Self::merge_into`] then
/// applies chunks/spills to the job under the lock, preserving drain order.
#[derive(Default)]
struct CollectingSink {
    chunks: Vec<(String, Option<JobAppendOptions>)>,
    spills: Vec<(usize, Option<String>)>,
    warnings: Vec<String>,
}

impl CollectingSink {
    fn merge_into(&mut self, job: &mut TrackedJob, retain_bytes: usize) {
        for (text, options) in std::mem::take(&mut self.chunks) {
            job.ring.append(&text, options, retain_bytes);
        }
        for (index, path) in std::mem::take(&mut self.spills) {
            if job.spill_paths.len() <= index {
                job.spill_paths.resize(index + 1, None);
            }
            job.spill_paths[index] = path;
        }
    }
}

impl PumpSink for CollectingSink {
    fn append(&mut self, text: &str, options: Option<JobAppendOptions>) {
        self.chunks.push((text.to_owned(), options));
    }

    fn spill(&mut self, index: usize, path: Option<String>) {
        self.spills.push((index, path));
    }

    fn warn(&mut self, message: String) {
        self.warnings.push(message);
    }
}

fn serves_owner(g: &RegistryInner, owner_scope: Option<&str>) -> bool {
    g.controllers.values().any(|c| match &c.scope {
        None => true,
        Some(scope) => owner_scope == Some(scope.as_str()),
    })
}

fn active_job_count(g: &RegistryInner, owner: Option<&SessionId>) -> usize {
    g.jobs
        .values()
        .filter(|job| job.owner.as_ref() == owner && job.status.is_active())
        .count()
}

fn not_found_err(id: &JobId) -> JobError {
    JobError::new(
        JobErrorCode::JobNotFound,
        format!("registered job \"{id}\""),
        format!("unknown job {id}"),
        "harness-jobs::registry::expect_job (upstream: packages/jobs/jobs-local/src/index.ts:392)",
        "call job_list to inspect active and settled job ids",
    )
}

fn assert_access(job: &TrackedJob, caller: Option<&SessionId>) -> Result<(), JobError> {
    if let Some(ref owner) = job.owner {
        if caller != Some(owner) {
            return Err(JobError::new(
                JobErrorCode::JobForeignSession,
                format!("caller matching owner session \"{owner}\""),
                format!("job {} belongs to another session", job.id),
                "harness-jobs::registry::assert_access (upstream: packages/jobs/jobs-local/src/index.ts:402-406)",
                "access only jobs owned by the calling session or unowned jobs",
            ));
        }
    }
    Ok(())
}

fn expect_job<'a>(
    g: &'a RegistryInner,
    id: &JobId,
    caller: Option<&SessionId>,
) -> Result<&'a TrackedJob, JobError> {
    let job = g.jobs.get(id).ok_or_else(|| not_found_err(id))?;
    assert_access(job, caller)?;
    Ok(job)
}

fn expect_job_mut<'a>(
    g: &'a mut RegistryInner,
    id: &JobId,
    caller: Option<&SessionId>,
) -> Result<&'a mut TrackedJob, JobError> {
    let job = g.jobs.get_mut(id).ok_or_else(|| not_found_err(id))?;
    assert_access(job, caller)?;
    Ok(job)
}

fn project_view(job: &TrackedJob) -> JobView {
    let mut seen = BTreeSet::new();
    let mut spill_paths = Vec::new();
    for path in job.spill_paths.iter().flatten() {
        if seen.insert(path.as_str()) {
            spill_paths.push(path.clone());
        }
    }
    JobView {
        id: job.id.clone(),
        kind: job.kind.clone(),
        label: job.label.clone(),
        description: job.description.clone(),
        owner: job.owner.clone(),
        output_limit_bytes: job.output_limit_bytes,
        status: job.status,
        attached: job.attached,
        progress: job.progress.clone(),
        detail: job.detail.clone(),
        exit_code: job.exit_code,
        started_at: job.started_at,
        finished_at: job.finished_at,
        output: JobOutputCoordinates {
            total: job.ring.total(),
            earliest: job.ring.earliest(),
            spill_paths,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{JobChannel, JobSourceRead};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct MockHooks {
        cancelled: Mutex<Vec<Option<String>>>,
        fail_cancel: bool,
    }

    impl MockHooks {
        fn new(fail_cancel: bool) -> Arc<Self> {
            Arc::new(Self {
                cancelled: Mutex::new(Vec::new()),
                fail_cancel,
            })
        }
    }

    impl JobHooks for MockHooks {
        fn cancel(&self, reason: Option<&str>) -> Result<(), String> {
            self.cancelled.lock().unwrap().push(reason.map(str::to_owned));
            if self.fail_cancel {
                Err("cancel failed".to_owned())
            } else {
                Ok(())
            }
        }
    }

    struct MockPullSource {
        chunks: Vec<(&'static str, Option<&'static str>)>,
        idx: usize,
        offset: usize,
    }

    impl JobOutputSource for MockPullSource {
        fn channel(&self) -> Option<JobChannel> {
            Some(JobChannel::Stdout)
        }
        fn read(&mut self, from_byte: usize) -> Result<JobSourceRead, String> {
            if self.idx >= self.chunks.len() {
                return Ok(JobSourceRead {
                    text: String::new(),
                    next_offset: from_byte,
                    lossy: false,
                    spill_path: None,
                });
            }
            let (text, spill) = self.chunks[self.idx];
            self.idx += 1;
            self.offset += text.len();
            Ok(JobSourceRead {
                text: text.to_owned(),
                next_offset: self.offset,
                lossy: false,
                spill_path: spill.map(str::to_owned),
            })
        }
    }

    fn fixed_clock() -> Arc<dyn Fn() -> u64 + Send + Sync> {
        let now = AtomicU64::new(1_700_000_000_000);
        Arc::new(move || now.fetch_add(100, Ordering::SeqCst))
    }

    #[test]
    fn registry_lifecycle_isolation_ring_pump_settlement_and_fail_closed_transitions() {
        let reg = LocalJobRegistry::new(
            LocalJobRegistryConfig {
                max_concurrent_jobs_per_owner: 2,
                retain_bytes: 32,
                settled_retain_bytes: 8,
                pump_poll_ms: 100,
            },
            fixed_clock(),
        )
        .unwrap();

        let owner_a = SessionId::new("sess-a").unwrap();
        let owner_b = SessionId::new("sess-b").unwrap();
        reg.register_live_owner(owner_a.clone(), Some("scope-a".to_owned()));
        reg.register_live_owner(owner_b.clone(), Some("scope-b".to_owned()));

        // Without controller -> JOB_CONTROLLER_UNAVAILABLE
        let mut spec = JobStartSpec::new("bash", "cargo test");
        spec.owner = Some(owner_a.clone());
        assert_eq!(
            reg.start(spec.clone(), Vec::new(), |_| Ok(MockHooks::new(false)))
                .unwrap_err()
                .code,
            JobErrorCode::JobControllerUnavailable
        );

        // Attach scoped controller for scope-a only
        let ctrl_a = reg.attach_controller("ctrl-a", Some("scope-a".to_owned()));

        // Owner B in scope-b still denied
        let mut spec_b = JobStartSpec::new("bash", "echo b");
        spec_b.owner = Some(owner_b.clone());
        assert_eq!(
            reg.start(spec_b, Vec::new(), |_| Ok(MockHooks::new(false)))
                .unwrap_err()
                .code,
            JobErrorCode::JobControllerUnavailable
        );

        // Subscribe owner_a events
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        let sub = reg.subscribe(
            JobEventFilter::Owner(owner_a.clone()),
            Arc::new(move |ev| {
                seen_c.lock().unwrap().push(ev.clone());
                Ok(())
            }),
        );

        // Start job with staged write + pull source
        let hooks = MockHooks::new(false);
        let hooks_c = Arc::clone(&hooks);
        let pull = Box::new(MockPullSource {
            chunks: vec![("init\n", Some("/tmp/s1.log")), ("tail\n", Some("/tmp/s1.log"))],
            idx: 0,
            offset: 0,
        });
        let job_id = reg
            .start(spec.clone(), vec![pull], move |h| {
                h.update_progress("1/2");
                h.append("staged\n", None);
                Ok(hooks_c)
            })
            .unwrap();

        // First event MUST be Registered, followed by Output from initial pump drain
        {
            let evs = seen.lock().unwrap();
            assert!(matches!(evs[0], JobEvent::Registered(_)));
            assert!(matches!(evs[1], JobEvent::Output { .. }));
        }

        // Session isolation: owner_b gets JOB_FOREIGN_SESSION
        assert_eq!(
            reg.get(&job_id, Some(&owner_b)).unwrap_err().code,
            JobErrorCode::JobForeignSession
        );
        // Unowned caller also denied on owned job
        assert_eq!(
            reg.get(&job_id, None).unwrap_err().code,
            JobErrorCode::JobForeignSession
        );

        // Observer read_at does NOT advance model cursor
        let obs = reg.read_at(&job_id, 0, Some(&owner_a)).unwrap();
        assert_eq!(obs.chunks.len(), 2);
        assert_eq!(obs.chunks[0].text, "staged\n");
        assert_eq!(obs.chunks[1].text, "init\n");

        // Removing live job fails closed with JOB_INVALID_TRANSITION
        assert_eq!(
            reg.remove(&job_id, Some(&owner_a)).unwrap_err().code,
            JobErrorCode::JobInvalidTransition
        );

        // Kill job transitions Running -> Stopping and forwards reason
        assert_eq!(
            reg.kill(&job_id, Some(&owner_a), Some("user cancelled")).unwrap(),
            JobKillOutcome::Requested
        );
        assert_eq!(
            reg.get(&job_id, Some(&owner_a)).unwrap().status,
            JobStatus::Stopping
        );
        assert_eq!(
            hooks.cancelled.lock().unwrap().as_slice(),
            &[Some("user cancelled".to_owned())]
        );

        // Strict settle drains remaining pull source ("tail\n"), merges kill reason, clears progress
        let settled = reg
            .settle_strict(
                &job_id,
                JobOutcome {
                    status: JobTerminalStatus::Killed,
                    detail: Some("signal: SIGTERM".to_owned()),
                    exit_code: None,
                    result: Some("final-val".to_owned()),
                },
                None,
                true,
                false,
            )
            .unwrap();
        assert_eq!(settled.status, JobStatus::Killed);
        assert_eq!(
            settled.detail.as_deref(),
            Some("signal: SIGTERM; user cancelled")
        );
        assert_eq!(settled.progress, None);

        // Second strict settle fails closed with JOB_INVALID_TRANSITION
        assert_eq!(
            reg.settle_strict(&job_id, JobOutcome::completed(), None, true, false)
                .unwrap_err()
                .code,
            JobErrorCode::JobInvalidTransition
        );
        // First-wins settle returns Ok(None)
        assert_eq!(
            reg.settle_first_wins(&job_id, JobOutcome::completed(), None, true, false)
                .unwrap(),
            None
        );

        // First consuming model read gets all unconsumed chunks + result once, then trims ring to settled_retain_bytes=8
        let r1 = reg.read(&job_id, Some(&owner_a)).unwrap();
        assert_eq!(r1.result.as_deref(), Some("final-val"));
        let joined: String = r1.chunks.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(joined, "staged\ninit\ntail\n");
        assert!(r1.job.output.total - r1.job.output.earliest <= 8);

        // Second model read delivers no duplicate result or chunks
        let r2 = reg.read(&job_id, Some(&owner_a)).unwrap();
        assert_eq!(r2.result, None);
        assert!(r2.chunks.is_empty());

        // Append after settlement drops cleanly with warning
        assert!(!reg.append_output(&job_id, "late", None).unwrap());
        assert!(!reg.warnings().is_empty());

        // Lifecycle log contains registered + settled (Invariant #1)
        let log = reg.lifecycle_log();
        assert_eq!(log.len(), 2);
        assert!(matches!(log[0], JobLifecycleRecord::Registered(_)));
        assert!(matches!(log[1], JobLifecycleRecord::Settled(_)));

        // Remove settled job succeeds
        reg.remove(&job_id, Some(&owner_a)).unwrap();
        assert_eq!(
            reg.get(&job_id, Some(&owner_a)).unwrap_err().code,
            JobErrorCode::JobNotFound
        );

        sub.unsubscribe();
        ctrl_a.detach();
    }

    #[test]
    fn registry_enforces_owner_limit_and_teardown_force_fail_on_cancel_error() {
        let reg = LocalJobRegistry::new(
            LocalJobRegistryConfig {
                max_concurrent_jobs_per_owner: 1,
                ..Default::default()
            },
            fixed_clock(),
        )
        .unwrap();
        let owner = SessionId::new("sess-1").unwrap();
        reg.register_live_owner(owner.clone(), None);
        let ctrl = reg.attach_controller("global", None);

        let mut spec = JobStartSpec::new("bash", "sleep 10");
        spec.owner = Some(owner.clone());
        let id = reg
            .start(spec.clone(), Vec::new(), |_| Ok(MockHooks::new(true)))
            .unwrap();

        // Limit reached
        assert_eq!(
            reg.start(spec, Vec::new(), |_| Ok(MockHooks::new(false)))
                .unwrap_err()
                .code,
            JobErrorCode::JobLimitReached
        );

        // Direct kill with failing cancel leaves status Running
        assert_eq!(
            reg.kill(&id, Some(&owner), None).unwrap_err().code,
            JobErrorCode::JobCancelFailed
        );
        assert_eq!(reg.get(&id, Some(&owner)).unwrap().status, JobStatus::Running);

        // Teardown force-fails the throwing cancel and drops the record
        let dropped = reg.teardown_owner(&owner);
        assert_eq!(dropped, vec![id.clone()]);
        assert!(reg.list(Some(&owner)).is_empty());
        let log = reg.lifecycle_log();
        assert!(matches!(
            log.last(),
            Some(JobLifecycleRecord::Settled(s))
                if s.status == JobTerminalStatus::Failed && !s.producer_reported && s.cause == JobSettleCause::Teardown
        ));

        ctrl.detach();
    }

    /// Source whose `read` re-enters the registry (`list` takes `inner`).
    /// If pump/settle held the lock during the external read this deadlocks;
    /// the timeout guard turns that into a test failure instead of a hang.
    struct ReentrantSource {
        registry: std::sync::Weak<LocalJobRegistry>,
        reads: usize,
        offset: usize,
    }
    impl JobOutputSource for ReentrantSource {
        fn read(&mut self, _from_byte: usize) -> Result<JobSourceRead, String> {
            if let Some(reg) = self.registry.upgrade() {
                // Re-entrant registry access from inside the external read.
                let _ = reg.list(None);
                let _ = reg.warnings();
            }
            self.reads += 1;
            let text = format!("chunk{}\n", self.reads);
            self.offset += text.len();
            Ok(JobSourceRead {
                text,
                next_offset: self.offset,
                lossy: false,
                spill_path: None,
            })
        }
    }

    fn run_with_timeout<T: Send + 'static>(
        what: &'static str,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{what} did not finish in 10s (inner lock held during external read?)"))
    }

    #[test]
    fn pump_and_settle_external_reads_run_outside_inner_lock() {
        // A4: re-entrant source must not deadlock pump_job or settle.
        let reg = LocalJobRegistry::new(LocalJobRegistryConfig::default(), fixed_clock()).unwrap();
        let ctrl = reg.attach_controller("global", None);
        let source = ReentrantSource {
            registry: Arc::downgrade(&reg),
            reads: 0,
            offset: 0,
        };
        // start() performs the initial drain (read #1, re-entrant).
        let id = reg
            .start(JobStartSpec::new("bash", "reentrant"), vec![Box::new(source)], |_| {
                Ok(MockHooks::new(false))
            })
            .unwrap();

        let reg2 = Arc::clone(&reg);
        let id2 = id.clone();
        run_with_timeout("pump_job", move || reg2.pump_job(&id2).unwrap());

        let reg3 = Arc::clone(&reg);
        let id3 = id.clone();
        let view = run_with_timeout("settle_first_wins", move || {
            reg3.settle_first_wins(&id3, JobOutcome::completed(), None, true, false)
                .unwrap()
        });
        assert!(view.is_some());

        // All three drains merged in order (initial + pump + final settle drain).
        let read = reg.read(&id, None).unwrap();
        let joined: String = read.chunks.iter().map(|c| c.text.as_str()).collect();
        assert_eq!(joined, "chunk1\nchunk2\nchunk3\n");
        ctrl.detach();
    }

    #[test]
    fn next_job_seq_overflow_fails_closed_without_registering() {
        // A5: checked_add — exhausted sequence must error, not reissue ids.
        let reg = LocalJobRegistry::new(LocalJobRegistryConfig::default(), fixed_clock()).unwrap();
        let ctrl = reg.attach_controller("global", None);
        reg.inner.lock().unwrap().next_job_seq = u64::MAX;
        let err = reg
            .start(JobStartSpec::new("bash", "overflow"), Vec::new(), |_| {
                Ok(MockHooks::new(false))
            })
            .unwrap_err();
        assert_eq!(err.code, JobErrorCode::JobLimitReached);
        assert!(reg.list(None).is_empty());
        ctrl.detach();
    }

    #[test]
    fn controller_registration_drop_unregisters_as_backstop() {
        // A5 Drop backstop: dropping without detach() removes the controller.
        let reg = LocalJobRegistry::new(LocalJobRegistryConfig::default(), fixed_clock()).unwrap();
        {
            let _ctrl = reg.attach_controller("global", None);
            let id = reg
                .start(JobStartSpec::new("bash", "one"), Vec::new(), |_| {
                    Ok(MockHooks::new(false))
                })
                .unwrap();
            reg.settle_first_wins(&id, JobOutcome::completed(), None, true, false)
                .unwrap();
        } // _ctrl dropped here without detach()
        let err = reg
            .start(JobStartSpec::new("bash", "two"), Vec::new(), |_| {
                Ok(MockHooks::new(false))
            })
            .unwrap_err();
        assert_eq!(err.code, JobErrorCode::JobControllerUnavailable);
    }
}
