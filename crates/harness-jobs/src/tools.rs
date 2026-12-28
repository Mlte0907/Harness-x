//! Pure-`std` `tool-jobs` rendering, parameter validation, completion-notice formatting, and
//! `harness-core` [`ToolDefinition`] builders (`job_output`, `job_list`, `job_kill`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/jobs/tool-jobs/src/render.ts:1-84` (`PublicJobSnapshot`, `jobDetail`,
//!     `publicJob`, `statusLine`, `renderModelDelta`)
//!   - `upstream/dsh/packages/jobs/tool-jobs/src/index.ts:1-599` (`Config`, `CompletionDelivery`,
//!     `fitWithSuffix`, `inlineCompletionNotice`, `fitCompletionNotice`, `readBody`,
//!     `validateJobId`, `job_output`, `job_list`, `job_kill`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps`
//!     defaults to `[]` for pure in-memory registry controls; hosts wiring real process/PTY
//!     producers may attach minimal caps via [`JobsToolContext::with_declared_caps`])
//!   - `AGENTS.md` §4 Invariant #3 (pure `std`, zero ambient I/O or wall-clock sleeping)

use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_types::SessionId;

use crate::error::{JobError, JobErrorCode};
use crate::registry::LocalJobRegistry;
use crate::ring::utf8_tail;
use crate::types::{JobChannel, JobChunk, JobId, JobKillOutcome, JobRead, JobStatus, JobView};

/// Default `job_output` wait duration in milliseconds (`tool-jobs/src/index.ts:66`).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;
/// Hard cap on any single wait in milliseconds (`tool-jobs/src/index.ts:67`).
pub const DEFAULT_MAX_WAIT_TIMEOUT_MS: u64 = 600_000;
/// Default inline output byte cap for completion notices (`tool-jobs/src/index.ts:70`).
pub const DEFAULT_INLINE_OUTPUT_BYTES: usize = 2048;

/// How an uncollected completion reaches an idle owner (`tool-jobs/src/index.ts:35`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompletionDelivery {
    Quiet,
    Wakeup,
}

/// Configuration for `tool-jobs` (`tool-jobs/src/index.ts:38-71, 240-250`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolJobsConfig {
    pub wait_timeout_ms: u64,
    pub max_wait_timeout_ms: u64,
    pub completion_delivery: CompletionDelivery,
    pub max_consecutive_wakes: Option<u64>,
    pub inline_output_bytes: usize,
}

impl Default for ToolJobsConfig {
    fn default() -> Self {
        Self {
            wait_timeout_ms: DEFAULT_WAIT_TIMEOUT_MS,
            max_wait_timeout_ms: DEFAULT_MAX_WAIT_TIMEOUT_MS,
            completion_delivery: CompletionDelivery::Wakeup,
            max_consecutive_wakes: None,
            inline_output_bytes: DEFAULT_INLINE_OUTPUT_BYTES,
        }
    }
}

impl ToolJobsConfig {
    pub fn validate(&self) -> Result<(), JobError> {
        let location =
            "harness-jobs::tools::ToolJobsConfig::validate (upstream: packages/jobs/tool-jobs/src/index.ts:241-250)";
        if self.wait_timeout_ms == 0 || self.max_wait_timeout_ms == 0 {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "positive wait_timeout_ms and max_wait_timeout_ms",
                format!(
                    "wait_timeout_ms={}, max_wait_timeout_ms={}",
                    self.wait_timeout_ms, self.max_wait_timeout_ms
                ),
                location,
                "set wait_timeout_ms and max_wait_timeout_ms to at least 1 ms",
            ));
        }
        if self.wait_timeout_ms > self.max_wait_timeout_ms {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "wait_timeout_ms <= max_wait_timeout_ms",
                format!(
                    "tool-jobs: waitTimeoutMs ({}) exceeds maxWaitTimeoutMs ({})",
                    self.wait_timeout_ms, self.max_wait_timeout_ms
                ),
                location,
                "raise max_wait_timeout_ms or lower wait_timeout_ms",
            ));
        }
        if self.max_consecutive_wakes == Some(0) {
            return Err(JobError::new(
                JobErrorCode::JobInvalidArgument,
                "max_consecutive_wakes >= 1 when set",
                "max_consecutive_wakes == 0",
                location,
                "set max_consecutive_wakes to at least 1 or None",
            ));
        }
        Ok(())
    }
}

/// Model-safe job snapshot omitting ownership and internal offsets (`render.ts:12-21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicJobSnapshot {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub status: JobStatus,
    pub detail: Option<String>,
    pub started_at: u64,
    pub finished_at: Option<u64>,
}

/// One-line qualifier beside status: live progress while running, terminal detail once settled
/// (`render.ts:29-31`).
pub fn job_detail(job: &JobView) -> Option<String> {
    job.progress.clone().or_else(|| job.detail.clone())
}

/// Strip ownership, offsets, and limits from a registry projection (`render.ts:38-49`).
pub fn public_job(job: &JobView) -> PublicJobSnapshot {
    PublicJobSnapshot {
        id: job.id.as_str().to_owned(),
        kind: job.kind.clone(),
        label: job.label.clone(),
        status: job.status,
        detail: job_detail(job),
        started_at: job.started_at,
        finished_at: job.finished_at,
    }
}

/// Render bracketed status line (`render.ts:56-60`).
pub fn status_line(status: JobStatus, detail: Option<&str>) -> String {
    match detail {
        Some(d) => format!("[status: {}, {d}]", status.as_str()),
        None => format!("[status: {}]", status.as_str()),
    }
}

/// Render one consuming model read: stdout/unlabeled first, then `[stderr]` section; `log` chunks
/// are omitted; dropped output appends the spill notice (`render.ts:74-84`).
pub fn render_model_delta(chunks: &[JobChunk], lossy: bool, spill_paths: &[String]) -> String {
    let visible: Vec<&JobChunk> = chunks
        .iter()
        .filter(|c| c.channel != Some(JobChannel::Log))
        .collect();
    let mut out = String::new();
    let mut err = String::new();
    for c in &visible {
        if c.channel == Some(JobChannel::Stderr) {
            err.push_str(&c.text);
        } else {
            out.push_str(&c.text);
        }
    }
    let sep = if !out.is_empty() && !out.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    let mut body = out;
    if !err.is_empty() {
        body.push_str(sep);
        body.push_str("[stderr]\n");
        body.push_str(&err);
    }
    if !lossy && !visible.iter().any(|c| c.gap_before) {
        return body;
    }
    let full_output = if spill_paths.is_empty() {
        "(unavailable)".to_owned()
    } else {
        spill_paths.join(", ")
    };
    let notice = format!("[some output was dropped from memory; full output: {full_output}]");
    if !body.is_empty() && !body.ends_with('\n') {
        body.push('\n');
    }
    body.push_str(&notice);
    body
}

/// UTF-8-safe head prefix of at most `max_bytes`.
pub fn retain_head(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// UTF-8-safe tail suffix of at most `max_bytes`.
pub fn retain_tail(text: &str, max_bytes: usize) -> &str {
    utf8_tail(text, max_bytes)
}

/// Fit `content + suffix` within `max_bytes`, keeping `suffix` and trimming the head of `content`
/// (`tool-jobs/src/index.ts:106-119`).
pub fn fit_with_suffix(
    content: &str,
    suffix: &str,
    max_bytes: Option<usize>,
    omitted: &str,
) -> String {
    let complete = format!("{content}{suffix}");
    let Some(limit) = max_bytes else {
        return complete;
    };
    if complete.len() <= limit {
        return complete;
    }
    let fixed = if content.ends_with(omitted.trim_start()) {
        suffix.to_owned()
    } else {
        format!("{omitted}{suffix}")
    };
    if fixed.len() >= limit {
        return retain_tail(&fixed, limit).to_owned();
    }
    format!("{}{fixed}", retain_tail(content, limit - fixed.len()))
}

/// Combine rendered delta with optional one-time producer result (`tool-jobs/src/index.ts:224-230`).
pub fn read_body(read: &JobRead) -> (String, PublicJobSnapshot) {
    let delta = render_model_delta(&read.chunks, read.lossy, &read.job.output.spill_paths);
    let text = match &read.result {
        None => delta,
        Some(res) => {
            if delta.is_empty() || delta.ends_with('\n') {
                format!("{delta}{res}")
            } else {
                format!("{delta}\n{res}")
            }
        }
    };
    (text, public_job(&read.job))
}

/// Render `job_output` text applying optional `output_limit_bytes` cap (`tool-jobs/src/index.ts:289-301, 412-415`).
pub fn render_job_output(text: &str, snapshot: &PublicJobSnapshot, output_limit_bytes: Option<usize>) -> String {
    let body = if text.is_empty() {
        "(no new output)"
    } else {
        text
    };
    let content = body.strip_suffix('\n').unwrap_or(body);
    let suffix = format!("\n{}", status_line(snapshot.status, snapshot.detail.as_deref()));
    fit_with_suffix(content, &suffix, output_limit_bytes, "\n[output truncated]")
}

/// Render `job_list` text (`tool-jobs/src/index.ts:537-540`).
pub fn render_job_list(jobs: &[PublicJobSnapshot]) -> String {
    if jobs.is_empty() {
        "(no background jobs)".to_owned()
    } else {
        jobs.iter()
            .map(|j| format!("{} [{}] {} — {}", j.id, j.kind, j.status.as_str(), j.label))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Render `job_kill` text (`tool-jobs/src/index.ts:575-578`).
pub fn render_job_kill(outcome: JobKillOutcome, snapshot: &PublicJobSnapshot) -> String {
    match outcome {
        JobKillOutcome::AlreadyFinished => format!(
            "job {} had already finished {}",
            snapshot.id,
            status_line(snapshot.status, snapshot.detail.as_deref())
        ),
        JobKillOutcome::Requested => format!("requested cancellation of job {}", snapshot.id),
    }
}

fn notice_detail(job: &JobView) -> String {
    let trimmed = job.label.trim_start();
    let label = match trimmed.find('\n') {
        None => trimmed.to_owned(),
        Some(idx) => format!("{}…", &trimmed[..idx]),
    };
    let snap = public_job(job);
    format!(
        " ({}: {}) finished {}",
        job.kind,
        label,
        status_line(snap.status, snap.detail.as_deref())
    )
}

/// Inline completion notice when output fits both `max_bytes` and `job.output_limit_bytes`
/// (`tool-jobs/src/index.ts:149-154`).
pub fn inline_completion_notice(job: &JobView, output: &str, max_bytes: usize) -> Option<String> {
    let head = format!("background job {}{}", job.id, notice_detail(job));
    let text = if output.is_empty() {
        format!("{head}. No new output.")
    } else {
        format!("{head}. Output:\n{}", output.strip_suffix('\n').unwrap_or(output))
    };
    let limit = job.output_limit_bytes.map_or(max_bytes, |cap| max_bytes.min(cap));
    (text.len() <= limit).then_some(text)
}

/// Bounded fallback completion notice (`tool-jobs/src/index.ts:156-177`).
pub fn fit_completion_notice(job: &JobView) -> String {
    let prefix = format!("background job {}", job.id);
    let detail = notice_detail(job);
    let action = "\nDone; job_output.";
    let complete = format!("{prefix}{detail}. Read its output with job_output.");
    let Some(max_bytes) = job.output_limit_bytes else {
        return complete;
    };
    if complete.len() <= max_bytes {
        return complete;
    }
    let omitted = "\n[notice truncated]";
    let fixed = format!("{prefix}{omitted}{action}");
    if fixed.len() <= max_bytes {
        return if fixed.len() == max_bytes {
            fixed
        } else {
            format!(
                "{prefix}{}{omitted}{action}",
                retain_head(&detail, max_bytes - fixed.len())
            )
        };
    }
    let compact = format!("{prefix}{action}");
    if compact.len() <= max_bytes {
        return compact;
    }
    let recovery = "background job ended; use job_list for id.";
    if recovery.len() <= max_bytes {
        return recovery.to_owned();
    }
    retain_head("job_list", max_bytes).to_owned()
}

/// Validate `job_id` tool parameter (`tool-jobs/src/index.ts:204-209`).
pub fn validate_job_id_arg(raw: Option<&str>) -> Result<JobId, ToolFailure> {
    let value = raw.ok_or_else(|| args_err("job_id is required"))?;
    if value.is_empty() {
        return Err(args_err("invalid job_id: expected a non-empty string"));
    }
    JobId::new(value).map_err(job_err_to_failure)
}

/// Validate optional `timeout_ms` tool parameter and clamp to `config.max_wait_timeout_ms`
/// (`tool-jobs/src/index.ts:420-422, 463`).
pub fn validate_wait_timeout_arg(
    raw: Option<&str>,
    config: &ToolJobsConfig,
) -> Result<u64, ToolFailure> {
    let Some(s) = raw else {
        return Ok(config.wait_timeout_ms.min(config.max_wait_timeout_ms));
    };
    let parsed = s
        .parse::<i64>()
        .map_err(|_| args_err("invalid timeout_ms: expected a positive integer"))?;
    if parsed <= 0 {
        return Err(args_err("invalid timeout_ms: expected a positive integer"));
    }
    Ok((parsed as u64).min(config.max_wait_timeout_ms))
}

// ---------------------------------------------------------------------------
// harness-core ToolDefinition builders (declared_caps = [] by default)
// ---------------------------------------------------------------------------

/// Shared context for pure-logic `job_output`, `job_list`, and `job_kill` tools.
///
/// # Capabilities (`declared_caps`)
/// Defaults to `declared_caps = []` (Blood Invariant #2) because these controls read/cancel
/// in-memory [`LocalJobRegistry`] entries without direct filesystem, network, or subprocess I/O.
/// Hosts attaching real process/PTY producers can add minimal caps via
/// [`JobsToolContext::with_declared_caps`].
#[derive(Clone)]
pub struct JobsToolContext {
    pub registry: Arc<LocalJobRegistry>,
    pub caller: Option<SessionId>,
    pub config: ToolJobsConfig,
    pub declared_caps: Vec<Cap>,
}

impl JobsToolContext {
    pub fn new(registry: Arc<LocalJobRegistry>, caller: Option<SessionId>) -> Self {
        Self {
            registry,
            caller,
            config: ToolJobsConfig::default(),
            declared_caps: Vec::new(),
        }
    }

    pub fn with_config(mut self, config: ToolJobsConfig) -> Result<Self, JobError> {
        config.validate()?;
        self.config = config;
        Ok(self)
    }

    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

fn args_err(msg: &str) -> ToolFailure {
    ToolFailure::with_info(msg, ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"))
}

fn job_err_to_failure(err: JobError) -> ToolFailure {
    let code = err.as_str();
    ToolFailure::with_info(err.found, ToolErrorInfo::new("JobError", code))
}

fn require_map(input: &ToolInput) -> Result<&std::collections::BTreeMap<String, String>, ToolFailure> {
    input
        .as_map()
        .ok_or_else(|| args_err("job tools expect structured key-value map arguments"))
}

fn apply_caps(def: ToolDefinition, caps: Vec<Cap>) -> ToolDefinition {
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build the `job_output` [`ToolDefinition`] (`tool-jobs/src/index.ts:390-523`).
pub fn job_output_tool(ctx: JobsToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "job_output",
        "Read a background job: output since the previous read for stream jobs, or the result of a finished final-output job.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let id = validate_job_id_arg(map.get("job_id").map(String::as_str))?;
            if let Some(raw_wait) = map.get("wait") {
                if raw_wait != "true" && raw_wait != "false" {
                    return Err(args_err("wait must be true or false"));
                }
            }
            let _timeout_ms =
                validate_wait_timeout_arg(map.get("timeout_ms").map(String::as_str), &ctx.config)?;
            let read = ctx
                .registry
                .read(&id, ctx.caller.as_ref())
                .map_err(job_err_to_failure)?;
            let limit = read.job.output_limit_bytes;
            let (text, snap) = read_body(&read);
            Ok(ToolExecutionSuccess::text(render_job_output(
                &text, &snap, limit,
            )))
        },
    );
    apply_caps(def, caps)
}

/// Build the `job_list` [`ToolDefinition`] (`tool-jobs/src/index.ts:525-549`).
pub fn job_list_tool(ctx: JobsToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "job_list",
        "List your background jobs (running and finished) with their ids, kinds, and statuses.",
        move |_req: &ToolExecutionRequest| {
            let jobs: Vec<PublicJobSnapshot> = ctx
                .registry
                .list(ctx.caller.as_ref())
                .into_iter()
                .filter(|j| !j.attached)
                .map(|j| public_job(&j))
                .collect();
            Ok(ToolExecutionSuccess::text(render_job_list(&jobs)))
        },
    );
    apply_caps(def, caps)
}

/// Build the `job_kill` [`ToolDefinition`] (`tool-jobs/src/index.ts:551-598`).
pub fn job_kill_tool(ctx: JobsToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "job_kill",
        "Request cancellation of a running background job.",
        move |req: &ToolExecutionRequest| {
            let map = require_map(&req.arguments)?;
            let id = validate_job_id_arg(map.get("job_id").map(String::as_str))?;
            let reason = map.get("reason").map(String::as_str);
            let outcome = ctx
                .registry
                .kill(&id, ctx.caller.as_ref(), reason)
                .map_err(job_err_to_failure)?;
            let view = ctx
                .registry
                .get(&id, ctx.caller.as_ref())
                .map_err(job_err_to_failure)?;
            let snap = public_job(&view);
            Ok(ToolExecutionSuccess::text(render_job_kill(outcome, &snap)))
        },
    );
    apply_caps(def, caps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::LocalJobRegistryConfig;
    use crate::types::{JobAppendOptions, JobHooks, JobOutcome, JobStartSpec};
    use harness_caps::{CapabilityGate, Grant};
    use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
    use harness_types::ToolCallId;

    struct NoopHooks;
    impl JobHooks for NoopHooks {
        fn cancel(&self, _reason: Option<&str>) -> Result<(), String> {
            Ok(())
        }
    }

    #[test]
    fn render_model_delta_separates_stderr_hides_log_and_notes_gaps() {
        let chunks = vec![
            JobChunk {
                at: 0,
                text: "out1".to_owned(),
                channel: Some(JobChannel::Stdout),
                gap_before: false,
            },
            JobChunk {
                at: 4,
                text: "secret-log".to_owned(),
                channel: Some(JobChannel::Log),
                gap_before: true,
            },
            JobChunk {
                at: 14,
                text: "err1\n".to_owned(),
                channel: Some(JobChannel::Stderr),
                gap_before: false,
            },
        ];
        // log channel's gap_before is NOT model-visible!
        let rendered = render_model_delta(&chunks, false, &[]);
        assert_eq!(rendered, "out1\n[stderr]\nerr1\n");

        // lossy = true appends spill notice
        let lossy = render_model_delta(&chunks, true, &["/tmp/a.log".to_owned()]);
        assert!(lossy.contains("[some output was dropped from memory; full output: /tmp/a.log]"));
    }

    #[test]
    fn tool_jobs_validate_and_execute_via_harness_core_tools_service() {
        let bad_cfg = ToolJobsConfig {
            wait_timeout_ms: 1000,
            max_wait_timeout_ms: 500,
            ..Default::default()
        };
        assert_eq!(bad_cfg.validate().unwrap_err().code, JobErrorCode::JobInvalidArgument);

        let reg = LocalJobRegistry::new(
            LocalJobRegistryConfig::default(),
            Arc::new(|| 1_700_000_000_000),
        )
        .unwrap();
        let owner = SessionId::new("owner-1").unwrap();
        reg.register_live_owner(owner.clone(), None);
        let ctrl = reg.attach_controller("tool-jobs", None);

        let mut spec = JobStartSpec::new("bash", "cargo check");
        spec.owner = Some(owner.clone());
        let jid = reg
            .start(spec, Vec::new(), |h| {
                h.append("compiling...\n", Some(JobAppendOptions { channel: Some(JobChannel::Stdout), gap_before: false }));
                Ok(Arc::new(NoopHooks))
            })
            .unwrap();

        // Attached job should be hidden from job_list
        let mut att = JobStartSpec::new("bash", "fg cmd");
        att.owner = Some(owner.clone());
        att.attached = true;
        let _att_id = reg.start(att, Vec::new(), |_| Ok(Arc::new(NoopHooks))).unwrap();

        let ctx = JobsToolContext::new(Arc::clone(&reg), Some(owner.clone()));
        let out_t = job_output_tool(ctx.clone());
        let list_t = job_list_tool(ctx.clone());
        let kill_t = job_kill_tool(ctx);
        assert!(out_t.declared_caps().is_empty());
        assert!(list_t.declared_caps().is_empty());
        assert!(kill_t.declared_caps().is_empty());

        let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _d1 = svc.register(out_t).unwrap();
        let _d2 = svc.register(list_t).unwrap();
        let _d3 = svc.register(kill_t).unwrap();
        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);

        // job_list hides attached job and lists detached job
        let listed = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c1").unwrap(),
                    "job_list",
                    ToolInput::map(Vec::<(&str, &str)>::new()),
                ),
                &gate,
            )
            .unwrap();
        assert!(listed.content()[0].contains(jid.as_str()));
        assert!(!listed.content()[0].contains("fg cmd"));

        // job_output rejects empty job_id and negative timeout_ms
        let bad = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c2").unwrap(),
                    "job_output",
                    ToolInput::map([("job_id", ""), ("timeout_ms", "100")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(bad.is_error());

        // Valid job_output reads delta + status line
        let out = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c3").unwrap(),
                    "job_output",
                    ToolInput::map([("job_id", jid.as_str())]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(out.content(), &["compiling...\n[status: running]"]);

        // job_kill requests cancellation
        let killed = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c4").unwrap(),
                    "job_kill",
                    ToolInput::map([("job_id", jid.as_str()), ("reason", "done")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(
            killed.content(),
            &[format!("requested cancellation of job {jid}")]
        );

        // Settle and verify completion notice + already-finished kill output
        let settled = reg
            .settle_strict(&jid, JobOutcome::completed(), None, true, false)
            .unwrap();
        let notice = inline_completion_notice(&settled, "", DEFAULT_INLINE_OUTPUT_BYTES).unwrap();
        assert!(notice.contains("No new output."));
        assert!(fit_completion_notice(&settled).contains("Read its output with job_output."));

        let already = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c5").unwrap(),
                    "job_kill",
                    ToolInput::map([("job_id", jid.as_str())]),
                ),
                &gate,
            )
            .unwrap();
        assert!(already.content()[0].contains("had already finished [status: completed]"));

        ctrl.detach();
    }
}
