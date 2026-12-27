//! Explicitly gated live/loopback Messages API smoke runner with fail-closed env preflight
//! and strictly redacted output (`M1.5-009`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/{config,adapter,host}.ts` (Messages transport
//!     wiring, `DEEPSEEK_BASE_URL` fallback, fail-closed `MISSING_CREDENTIAL` before network)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:36-41` (`normalizeApiKey`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/overview.txt` & `effects.txt:5-23` (zero direct `std::env`,
//!     `std::fs`, or `SystemTime` in library code; env, host caps, log, and clock are injected,
//!     Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (deny-by-default `CapabilityGate`, explicit
//!     opt-in gate before any public network call, Invariant #2)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt` (closed `SmokeMode` enum, structured
//!     five-field `HarnessError`)
//!   - `AGENTS.md` §4 Invariants #1–#4, §5, §6
//! - **Own design (`own-design`)**:
//!   - `--smoke-live` is an explicit opt-in entrypoint requiring complete `HARNESSX_LLM_*` env
//!     config plus a valid exported API key; missing/partial config fails closed BEFORE any
//!     network request and states exactly what the owner must supply (endpoint, model, key env
//!     var, and spend/quota confirmation).
//!   - Default CLI invocations (without `--smoke-live`) NEVER send requests to non-loopback public
//!     endpoints even if live env vars are present in the shell.
//!   - `SmokeReport::render_redacted()` emits ONLY structural metadata (`smoke_mode`,
//!     `endpoint_host`, `model`, `provider_id`, `api_key_env`, `http_status`, `elapsed_ms`,
//!     `preset_id`, `loader_plan`, `session_events`, `tool_records`, `approval_events`,
//!     `turns_run`, `turn_steps`, `final_text_bytes`) — NEVER raw API keys, auth headers, or
//!     raw model response bodies.

use std::sync::Arc;

use harness_caps::{ApprovalAnswerer, ApprovalPolicy, CapabilityGate, ClockCap, HostCaps};
use harness_cordis::AgentPresetRegistry;
use harness_core::ToolDefinition;
use harness_llm::redact_secrets;
use harness_log::AppendOnlyLog;
use harness_settings::EnvLookup;
use harness_types::{ErrorCode, HarnessError, SessionId};

use crate::boot::{run_headless, HeadlessBootOutcome, HeadlessRunConfig, HeadlessRunReport};
use crate::provider_wiring::{
    resolve_cli_provider, AssembledMessagesProvider, CliProviderResolution,
    ENV_DEEPSEEK_BASE_URL, ENV_LLM_API_KEY_ENV, ENV_LLM_BASE_URL, ENV_LLM_MODEL,
};

/// Whether a smoke run targeted a local loopback mock or a public HTTPS endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmokeMode {
    /// Local loopback (`127.0.0.1` / `localhost` / `[::1]`) mock endpoint.
    Loopback,
    /// Public remote HTTPS endpoint (requires explicit `--smoke-live` + owner-supplied key).
    LivePublic,
}

impl SmokeMode {
    /// Canonical lowercase label for structured reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::LivePublic => "live-public",
        }
    }
}

/// Strictly redacted smoke run report (`own-design`).
///
/// Never stores or prints API key plaintext, raw HTTP headers, or raw response bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmokeReport {
    /// Loopback mock vs public HTTPS endpoint.
    pub mode: SmokeMode,
    /// Target endpoint `host[:port]` (credentials, query, and path omitted).
    pub endpoint_host: String,
    /// Target model identifier.
    pub model: String,
    /// Configured provider route identifier.
    pub provider_id: String,
    /// Name of the environment variable holding the API key (NEVER the secret value).
    pub api_key_env: String,
    /// Observed HTTP status (`200` on successful Messages SSE completion).
    pub http_status: u16,
    /// Elapsed wall/virtual milliseconds measured via injected [`ClockCap`].
    pub elapsed_ms: u64,
    /// Selected preset id.
    pub preset_id: String,
    /// Deterministic `Loader::plan` mount order.
    pub loader_plan: Vec<String>,
    /// Total append-only session events recorded (Invariant #1).
    pub session_events: usize,
    /// Total tool dispatches recorded (including intercepted calls, Invariant #2).
    pub tool_records: usize,
    /// Total paired `approval/asked` + `approval/decided` audit events recorded.
    pub approval_events: usize,
    /// Completed agent turns.
    pub turns_run: u32,
    /// Steps executed inside the smoke turn.
    pub turn_steps: u32,
    /// Byte length of the final assistant text (raw text omitted from smoke report).
    pub final_text_bytes: usize,
}

impl SmokeReport {
    /// Render a deterministic, strictly redacted key-value summary for stdout.
    ///
    /// Reports ONLY endpoint host, model, status, elapsed_ms, preset/plan, and event counts;
    /// API key plaintext is guaranteed absent.
    pub fn render_redacted(&self) -> String {
        let lines = [
            format!("smoke_mode: {}", self.mode.as_str()),
            format!("endpoint_host: {}", self.endpoint_host),
            format!("provider_id: {}", self.provider_id),
            format!("model: {}", self.model),
            format!("api_key_env: {}", self.api_key_env),
            format!("http_status: {}", self.http_status),
            format!("elapsed_ms: {}", self.elapsed_ms),
            format!("preset: {}", self.preset_id),
            format!("loader_plan: [{}]", self.loader_plan.join(", ")),
            format!("turns_run: {}", self.turns_run),
            format!("turn_steps: {}", self.turn_steps),
            format!("session_events: {}", self.session_events),
            format!("tool_records: {}", self.tool_records),
            format!("approval_events: {}", self.approval_events),
            format!("final_text_bytes: {}", self.final_text_bytes),
        ];
        lines.join("\n")
    }
}

/// Extract strictly `host[:port]` from an HTTP(S) URL string, stripping scheme, path, query,
/// fragment, and any accidental userinfo.
pub fn extract_endpoint_host(url: &str) -> String {
    let without_scheme = match url.find("://") {
        Some(idx) => &url[idx + 3..],
        None => url,
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    // Defense-in-depth: strip any userinfo even though ValidatedBaseUrl already rejects `@`.
    match authority.rsplit_once('@') {
        Some((_, host_port)) => host_port.to_owned(),
        None => authority.to_owned(),
    }
}

/// Strict fail-closed preflight for `--smoke-live`.
///
/// Unlike [`resolve_cli_provider`], an empty environment NEVER falls back to the offline demo:
/// missing/partial configuration or a missing/invalid referenced key returns a structured
/// five-field [`HarnessError`] explaining exactly what the owner must supply before any network
/// request is attempted.
pub fn resolve_smoke_provider(
    env_lookup: Arc<dyn EnvLookup>,
) -> Result<AssembledMessagesProvider, HarnessError> {
    match resolve_cli_provider(env_lookup) {
        Ok(CliProviderResolution::Live(assembled)) => Ok(assembled),
        Ok(CliProviderResolution::OfflineDemo) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "complete live smoke env config: {ENV_LLM_BASE_URL} (or {ENV_DEEPSEEK_BASE_URL}), {ENV_LLM_MODEL}, {ENV_LLM_API_KEY_ENV}, and exported key value"
            ),
            "no live LLM environment variables set for `--smoke-live`",
            "harness-cli::smoke::resolve_smoke_provider (upstream: packages/llm/llm-deepseek/src/adapter.ts:115)",
            format!(
                "owner confirmation required before public smoke: provide endpoint ({ENV_LLM_BASE_URL} or {ENV_DEEPSEEK_BASE_URL}), model ({ENV_LLM_MODEL}), key env var name ({ENV_LLM_API_KEY_ENV}=DEEPSEEK_API_KEY), export that key in the shell, and confirm spend/quota budget (see docs/smoke-runbook.md)"
            ),
        )),
        Err(err) => Err(enrich_smoke_preflight_error(err)),
    }
}

/// Enforce that non-loopback public network requests are refused unless `--smoke-live` was
/// explicitly requested on argv (default CLI invocations NEVER touch the public internet).
pub fn guard_public_endpoint_opt_in(
    assembled: &AssembledMessagesProvider,
    smoke_live_flag: bool,
) -> Result<(), HarnessError> {
    if !assembled.messages_config().base_url().is_loopback() && !smoke_live_flag {
        let host = extract_endpoint_host(assembled.messages_config().base_url().as_str());
        return Err(HarnessError::new(
            ErrorCode::CapabilityDenied,
            "explicit `--smoke-live` opt-in flag before sending requests to a non-loopback public endpoint",
            format!(
                "refused default public network request to `{host}` without `--smoke-live`"
            ),
            "harness-cli::smoke::guard_public_endpoint_opt_in",
            "pass `--smoke-live` after confirming endpoint/key/quota, or point HARNESSX_LLM_BASE_URL to a local loopback mock (http://127.0.0.1:<port>)",
        ));
    }
    Ok(())
}

/// Configuration for executing one bounded smoke session over injected capabilities, log, clock,
/// preset registry, and pre-validated [`AssembledMessagesProvider`].
pub struct SmokeSessionConfig<H, L, C>
where
    H: HostCaps + 'static,
    L: AppendOnlyLog + Send + 'static,
    C: ClockCap + Clone + 'static,
{
    pub argv: Vec<String>,
    pub session_id: SessionId,
    pub prompt: String,
    pub system_prompt: Option<String>,
    pub host: Arc<H>,
    pub log: L,
    pub clock: C,
    pub preset_registry: AgentPresetRegistry,
    pub assembled: AssembledMessagesProvider,
    pub gate: CapabilityGate,
    pub tools: Vec<ToolDefinition>,
    pub approval: Option<(ApprovalPolicy, Vec<Arc<dyn ApprovalAnswerer>>)>,
    pub max_turns: u32,
}

/// Execute one bounded smoke session (loopback or explicitly gated live public) and return both
/// the strictly redacted [`SmokeReport`] and underlying [`HeadlessRunReport`].
pub fn run_smoke_session<H, L, C>(
    cfg: SmokeSessionConfig<H, L, C>,
) -> Result<(SmokeReport, HeadlessRunReport), HarnessError>
where
    H: HostCaps + 'static,
    L: AppendOnlyLog + Send + 'static,
    C: ClockCap + Clone + 'static,
{
    let clock_probe = cfg.clock.clone();
    let start_ms = clock_probe.now_ms().unwrap_or(0);

    let mode = if cfg.assembled.messages_config().base_url().is_loopback() {
        SmokeMode::Loopback
    } else {
        SmokeMode::LivePublic
    };
    let endpoint_host = extract_endpoint_host(cfg.assembled.messages_config().base_url().as_str());
    let model = cfg.assembled.call_config().model.clone();
    let provider_id = cfg.assembled.call_config().provider.clone();
    let api_key_env = cfg.assembled.messages_config().api_key_env().as_str().to_owned();

    let outcome = run_headless(HeadlessRunConfig {
        argv: cfg.argv,
        session_id: cfg.session_id,
        prompt: cfg.prompt,
        system_prompt: cfg.system_prompt,
        host: cfg.host,
        log: cfg.log,
        clock: cfg.clock,
        preset_registry: cfg.preset_registry,
        provider: cfg.assembled.into_llm_provider(),
        call_config: cfg.assembled.call_config().clone(),
        gate: cfg.gate,
        tools: cfg.tools,
        approval: cfg.approval,
        ready: None,
        exit: None,
        max_turns: cfg.max_turns,
    })
    .map_err(redact_harness_error)?;

    let end_ms = clock_probe.now_ms().unwrap_or(start_ms);
    let elapsed_ms = end_ms.saturating_sub(start_ms);

    let HeadlessBootOutcome::Completed(report) = outcome else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "completed smoke session report",
            "unexpected terminal outcome during smoke session",
            "harness-cli::smoke::run_smoke_session",
            "invoke `--smoke-live` without `--help` or `--version`",
        ));
    };

    let smoke = SmokeReport {
        mode,
        endpoint_host,
        model,
        provider_id,
        api_key_env,
        http_status: 200,
        elapsed_ms,
        preset_id: report.preset_id.clone(),
        loader_plan: report.mount_plan.clone(),
        session_events: report.session_events.len(),
        tool_records: report.tool_records.len(),
        approval_events: report.approval_events.len(),
        turns_run: report.loop_summary.turns_run,
        turn_steps: report.turn_outcome.steps,
        final_text_bytes: report.turn_outcome.final_text.len(),
    };

    Ok((smoke, report))
}

fn enrich_smoke_preflight_error(err: HarnessError) -> HarnessError {
    let scrubbed = redact_harness_error(err);
    HarnessError::new(
        scrubbed.code,
        scrubbed.expected,
        scrubbed.found,
        scrubbed.location,
        format!(
            "{} (for public smoke, owner must confirm endpoint, model, API key env var, and quota; see docs/smoke-runbook.md)",
            scrubbed.fix_hint
        ),
    )
}

/// Defense-in-depth scrubbing of any structured [`HarnessError`] returned from smoke execution so
/// key-shaped tokens can never leak into stderr/logs.
pub fn redact_harness_error(err: HarnessError) -> HarnessError {
    HarnessError::new(
        err.code,
        redact_secrets(&err.expected),
        redact_secrets(&err.found),
        redact_secrets(&err.location),
        redact_secrets(&err.fix_hint),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_settings::MemoryEnvLookup;

    #[test]
    fn extract_endpoint_host_strips_scheme_path_and_userinfo() {
        assert_eq!(
            extract_endpoint_host("https://api.deepseek.com/anthropic"),
            "api.deepseek.com"
        );
        assert_eq!(
            extract_endpoint_host("http://127.0.0.1:18080/v1"),
            "127.0.0.1:18080"
        );
        assert_eq!(extract_endpoint_host("http://[::1]:9000/api"), "[::1]:9000");
        assert_eq!(
            extract_endpoint_host("https://user:secret@example.com:8443/v1?x=1"),
            "example.com:8443"
        );
    }

    #[test]
    fn smoke_preflight_fails_closed_when_env_or_key_missing_and_explains_owner_requirements() {
        // 1. Empty env -> InvalidInput with owner checklist in fix_hint
        let empty = Arc::new(MemoryEnvLookup::new("empty"));
        let err_empty = resolve_smoke_provider(empty).unwrap_err();
        assert_eq!(err_empty.code, ErrorCode::InvalidInput);
        assert!(err_empty.fix_hint.contains("owner"));
        assert!(err_empty.fix_hint.contains("docs/smoke-runbook.md"));
        assert!(err_empty.fix_hint.contains(ENV_LLM_BASE_URL));
        assert!(err_empty.fix_hint.contains(ENV_LLM_MODEL));
        assert!(err_empty.fix_hint.contains(ENV_LLM_API_KEY_ENV));

        // 2. Missing exported secret -> NotFound, zero network
        let no_key = Arc::new(
            MemoryEnvLookup::new("no-key")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-chat")
                .with_var(ENV_LLM_API_KEY_ENV, "OWNER_DEEPSEEK_KEY"),
        );
        let err_key = resolve_smoke_provider(no_key).unwrap_err();
        assert_eq!(err_key.code, ErrorCode::NotFound);
        assert!(err_key.found.contains("OWNER_DEEPSEEK_KEY"));
        assert!(err_key.fix_hint.contains("docs/smoke-runbook.md"));

        // 3. Raw secret accidentally placed in HARNESSX_LLM_API_KEY_ENV -> NEVER echoed
        let raw_secret = "sk-owner-live-secret-do-not-print-55443322";
        let bad_env = Arc::new(
            MemoryEnvLookup::new("bad-name")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-chat")
                .with_var(ENV_LLM_API_KEY_ENV, raw_secret),
        );
        let err_raw = resolve_smoke_provider(bad_env).unwrap_err();
        assert_eq!(err_raw.code, ErrorCode::InvalidInput);
        let rendered_err = err_raw.to_string();
        assert!(!rendered_err.contains(raw_secret));
        assert!(!rendered_err.contains("55443322"));
    }

    #[test]
    fn public_endpoint_is_blocked_without_explicit_smoke_live_flag() {
        let env = Arc::new(
            MemoryEnvLookup::new("public-ready")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-chat")
                .with_var(ENV_LLM_API_KEY_ENV, "DEEPSEEK_API_KEY")
                .with_var("DEEPSEEK_API_KEY", "sk-synthetic-not-sent-123456"),
        );
        let assembled = resolve_smoke_provider(env).unwrap();

        let blocked = guard_public_endpoint_opt_in(&assembled, false).unwrap_err();
        assert_eq!(blocked.code, ErrorCode::CapabilityDenied);
        assert!(blocked.found.contains("api.deepseek.com"));
        assert!(blocked.expected.contains("--smoke-live"));
        assert!(!blocked.to_string().contains("sk-synthetic-not-sent-123456"));

        // Explicitly passing `--smoke-live` satisfies the gate.
        assert!(guard_public_endpoint_opt_in(&assembled, true).is_ok());
    }

    #[test]
    fn smoke_report_render_redacted_contains_only_metadata_and_zero_secret_plaintext() {
        let secret = "sk-live-secret-never-leak-0011223344";
        let report = SmokeReport {
            mode: SmokeMode::Loopback,
            endpoint_host: "127.0.0.1:43210".to_owned(),
            model: "deepseek-chat".to_owned(),
            provider_id: "deepseek".to_owned(),
            api_key_env: "DEEPSEEK_API_KEY".to_owned(),
            http_status: 200,
            elapsed_ms: 42,
            preset_id: "config".to_owned(),
            loader_plan: vec!["llm".to_owned(), "tools".to_owned(), "agent".to_owned()],
            session_events: 9,
            tool_records: 3,
            approval_events: 6,
            turns_run: 1,
            turn_steps: 4,
            final_text_bytes: 58,
        };

        let rendered = report.render_redacted();
        assert!(rendered.contains("smoke_mode: loopback"));
        assert!(rendered.contains("endpoint_host: 127.0.0.1:43210"));
        assert!(rendered.contains("model: deepseek-chat"));
        assert!(rendered.contains("api_key_env: DEEPSEEK_API_KEY"));
        assert!(rendered.contains("http_status: 200"));
        assert!(rendered.contains("elapsed_ms: 42"));
        assert!(rendered.contains("session_events: 9"));
        assert!(rendered.contains("tool_records: 3"));
        assert!(rendered.contains("loader_plan: [llm, tools, agent]"));
        assert!(!rendered.contains(secret));

        // Redact helper also scrubs accidental sk-* tokens in errors.
        let leaky = HarnessError::new(
            ErrorCode::IoError,
            "ok",
            format!("upstream echoed {secret}"),
            "test",
            "retry",
        );
        let scrubbed = redact_harness_error(leaky);
        assert!(!scrubbed.to_string().contains(secret));
        assert!(!scrubbed.to_string().contains("0011223344"));
    }
}
