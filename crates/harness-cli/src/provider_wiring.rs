//! CLI `MessagesProvider` assembly from environment configuration (`M1.5-006`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/config.ts:119,122,335-341` (`PUBLIC_BASE_URL`,
//!     `DEEPSEEK_BASE_URL` env fallback, HTTP(S) root validation without credentials/query/fragment)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/adapter.ts:110-125` (fail-closed
//!     `MISSING_CREDENTIAL` before any HTTP request)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/host.ts:47-85` (provider wiring into runtime)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:36-41` (`normalizeApiKey`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:1357-1423` (fail-loud startup on invalid config)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient `std::env` in library code; all env
//!     reads flow through an injected `Arc<dyn EnvLookup>`, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30,103` & `AGENTS.md` §4 Invariant #2, §5, §6
//!     (keys referenced solely by env var name via `CredentialRef`; plaintext secrets never stored
//!     on config/provider structs and never emitted in logs, errors, or `Debug` output)
//! - **Own design (`own-design`)**:
//!   - Explicit two-mode policy (no silent fallback on partial/misconfigured env):
//!     1. **Offline Demo (`CliProviderResolution::OfflineDemo`)**: when NONE of the live LLM
//!        configuration env vars (`HARNESSX_LLM_BASE_URL`, `DEEPSEEK_BASE_URL`,
//!        `HARNESSX_LLM_MODEL`, `HARNESSX_LLM_API_KEY_ENV`, `HARNESSX_LLM_PROVIDER_ID`) are set,
//!        the CLI preserves M1's exact deterministic offline `MockProvider` demo behavior.
//!     2. **Live `MessagesProvider` (`CliProviderResolution::Live`)**: once ANY live LLM config
//!        env var is set, assembly is strictly **fail-closed**: `base_url` (`HARNESSX_LLM_BASE_URL`
//!        or fallback `DEEPSEEK_BASE_URL`), `model` (`HARNESSX_LLM_MODEL`), and `api_key_env`
//!        (`HARNESSX_LLM_API_KEY_ENV`, an env var *name* validated by `CredentialRef`, never a raw
//!        secret) MUST all be present and valid, AND the secret referenced at `env[api_key_env]`
//!        MUST exist and pass `normalize_api_key` (value is dropped immediately after preflight
//!        and resolved lazily by `MessagesProvider` at request time). Missing or invalid fields
//!        return a structured five-field `HarnessError` without touching the network.

use std::fmt;
use std::sync::Arc;

use harness_core::{AgentLogSink, AgentLoop, AgentLoopConfig, ToolsService};
use harness_llm::{CallConfig, LlmProvider};
use harness_settings::{normalize_api_key, ApiKeyRejection, CredentialRef, EnvLookup};
use harness_transport::{MessagesConfig, MessagesProvider, DEFAULT_PROVIDER_ID};
use harness_types::{ErrorCode, HarnessError};

/// Primary env var for the Messages API base URL (`https://...`, or loopback `http://...`).
pub const ENV_LLM_BASE_URL: &str = "HARNESSX_LLM_BASE_URL";
/// Upstream DSH fallback env var for the DeepSeek base URL (`llm-deepseek/src/config.ts:122`).
pub const ENV_DEEPSEEK_BASE_URL: &str = "DEEPSEEK_BASE_URL";
/// Required env var naming the model identifier (e.g. `deepseek-chat`, `deepseek-flash`).
pub const ENV_LLM_MODEL: &str = "HARNESSX_LLM_MODEL";
/// Required env var holding the **name** of the env var that contains the API key
/// (e.g. `HARNESSX_LLM_API_KEY_ENV=DEEPSEEK_API_KEY`; never a raw secret).
pub const ENV_LLM_API_KEY_ENV: &str = "HARNESSX_LLM_API_KEY_ENV";
/// Optional env var overriding the provider route identifier (default `"deepseek"`).
pub const ENV_LLM_PROVIDER_ID: &str = "HARNESSX_LLM_PROVIDER_ID";

/// Validated live `MessagesProvider` assembly ready to be injected into [`AgentLoop`].
///
/// Holds ONLY the validated [`MessagesConfig`] (containing `CredentialRef` env var name, never
/// a raw secret), the lazily-resolving `Arc<MessagesProvider>`, and the [`CallConfig`].
#[derive(Clone)]
pub struct AssembledMessagesProvider {
    provider: Arc<MessagesProvider>,
    call_config: CallConfig,
}

impl fmt::Debug for AssembledMessagesProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssembledMessagesProvider")
            .field("provider", &self.provider)
            .field("call_config", &self.call_config)
            .finish()
    }
}

impl AssembledMessagesProvider {
    /// Borrow the concrete [`MessagesProvider`].
    pub fn provider(&self) -> &Arc<MessagesProvider> {
        &self.provider
    }

    /// Upcast the assembled [`MessagesProvider`] to `Arc<dyn LlmProvider>` for [`AgentLoop`].
    pub fn into_llm_provider(&self) -> Arc<dyn LlmProvider> {
        Arc::clone(&self.provider) as Arc<dyn LlmProvider>
    }

    /// Borrow the validated [`MessagesConfig`].
    pub fn messages_config(&self) -> &MessagesConfig {
        self.provider.config()
    }

    /// Borrow the assembled [`CallConfig`] (`provider_id` + `model`).
    pub fn call_config(&self) -> &CallConfig {
        &self.call_config
    }

    /// Assemble an [`AgentLoop`] wired with this [`MessagesProvider`] without issuing any network
    /// request.
    pub fn build_agent_loop(
        &self,
        tools: ToolsService,
        agent_sink: Arc<dyn AgentLogSink>,
        system_prompt: Option<String>,
        max_turns: u32,
    ) -> Result<AgentLoop, HarnessError> {
        let mut cfg = AgentLoopConfig::new(self.call_config.clone()).with_max_turns(max_turns);
        if let Some(sys) = system_prompt {
            cfg = cfg.with_system_prompt(sys);
        }
        AgentLoop::new(cfg, self.into_llm_provider(), tools, agent_sink)
    }
}

/// Result of resolving CLI LLM provider configuration from an injected [`EnvLookup`].
#[derive(Debug, Clone)]
pub enum CliProviderResolution {
    /// No live LLM configuration env vars were set: use the deterministic M1 offline demo
    /// (`MockProvider`).
    OfflineDemo,
    /// All required live LLM env vars (`base_url`, `model`, `api_key_env`) and the referenced
    /// API key were validated: use the assembled real TLS [`MessagesProvider`].
    Live(AssembledMessagesProvider),
}

/// Inspect `env_lookup` and either select [`CliProviderResolution::OfflineDemo`] (when zero live
/// LLM env vars are configured) or fail-closed assemble a [`MessagesProvider`] into
/// [`CliProviderResolution::Live`].
///
/// Never reads `std::env` directly; callers pass `Arc::new(ProcessEnvLookup)` at the binary edge
/// or `Arc::new(MemoryEnvLookup)` in unit tests (Invariant #3).
pub fn resolve_cli_provider(
    env_lookup: Arc<dyn EnvLookup>,
) -> Result<CliProviderResolution, HarnessError> {
    let raw_base_url = lookup_non_empty(env_lookup.as_ref(), ENV_LLM_BASE_URL)
        .or_else(|| lookup_non_empty(env_lookup.as_ref(), ENV_DEEPSEEK_BASE_URL));
    let raw_model = lookup_non_empty(env_lookup.as_ref(), ENV_LLM_MODEL);
    let raw_api_key_env = lookup_non_empty(env_lookup.as_ref(), ENV_LLM_API_KEY_ENV);
    let raw_provider_id = lookup_non_empty(env_lookup.as_ref(), ENV_LLM_PROVIDER_ID);

    // Also treat explicitly-set empty strings on any live LLM config var as an active
    // (misconfigured) live intent so fail-closed triggers rather than silently falling back.
    let any_configured = env_lookup.get_env(ENV_LLM_BASE_URL).is_some()
        || env_lookup.get_env(ENV_DEEPSEEK_BASE_URL).is_some()
        || env_lookup.get_env(ENV_LLM_MODEL).is_some()
        || env_lookup.get_env(ENV_LLM_API_KEY_ENV).is_some()
        || env_lookup.get_env(ENV_LLM_PROVIDER_ID).is_some();

    if !any_configured {
        return Ok(CliProviderResolution::OfflineDemo);
    }

    let mut missing = Vec::new();
    if raw_base_url.is_none() {
        missing.push(format!("{ENV_LLM_BASE_URL} (or {ENV_DEEPSEEK_BASE_URL})"));
    }
    if raw_model.is_none() {
        missing.push(ENV_LLM_MODEL.to_owned());
    }
    if raw_api_key_env.is_none() {
        missing.push(ENV_LLM_API_KEY_ENV.to_owned());
    }

    if !missing.is_empty() {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "complete live LLM env config: {ENV_LLM_BASE_URL} (or {ENV_DEEPSEEK_BASE_URL}), {ENV_LLM_MODEL}, and {ENV_LLM_API_KEY_ENV}"
            ),
            format!("partial live LLM env config; missing: {}", missing.join(", ")),
            "harness-cli::provider_wiring::resolve_cli_provider (upstream: packages/llm/llm-deepseek/src/config.ts:122,335)",
            format!(
                "set all required env vars ({ENV_LLM_BASE_URL}, {ENV_LLM_MODEL}, {ENV_LLM_API_KEY_ENV}) or unset all of them to run the offline demo"
            ),
        ));
    }

    let base_url = raw_base_url.expect("checked non-empty");
    let model = raw_model.expect("checked non-empty");
    let api_key_env_raw = raw_api_key_env.expect("checked non-empty");

    // Validate `api_key_env` as a POSIX env var name FIRST so raw secrets accidentally placed in
    // `HARNESSX_LLM_API_KEY_ENV` are rejected WITHOUT ever echoing their value.
    let cred_ref = CredentialRef::new(&api_key_env_raw).map_err(|_| {
        HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "{ENV_LLM_API_KEY_ENV} to contain a valid POSIX env var name (^[A-Za-z_][A-Za-z0-9_]*$), never a raw secret"
            ),
            format!("{ENV_LLM_API_KEY_ENV} is not a valid environment variable name (value redacted)"),
            "harness-cli::provider_wiring::resolve_cli_provider (upstream: packages/credentials/credentials/src/index.ts:31)",
            format!(
                "set {ENV_LLM_API_KEY_ENV}=DEEPSEEK_API_KEY and export the actual key in DEEPSEEK_API_KEY"
            ),
        )
    })?;

    // Validate base_url & build MessagesConfig (enforces HTTPS for non-loopback, rejects creds/query/fragment).
    let mut messages_cfg = MessagesConfig::new(&base_url, cred_ref.as_str())
        .map_err(|e| e.to_harness_error())?;

    let provider_id = raw_provider_id.unwrap_or_else(|| DEFAULT_PROVIDER_ID.to_owned());
    messages_cfg = messages_cfg
        .with_provider_id(provider_id.clone())
        .map_err(|e| e.to_harness_error())?;

    // Fail-closed preflight check: verify the referenced API key env var is present and valid
    // BEFORE constructing the provider, then drop the SecretValue immediately so no secret
    // persists on any struct (MessagesProvider resolves lazily on each `complete()` call).
    preflight_api_key(env_lookup.as_ref(), &cred_ref)?;

    let call_config = CallConfig::new(provider_id, model);
    call_config.validate().map_err(|e| e.to_harness_error())?;

    let provider = Arc::new(MessagesProvider::with_env_lookup(messages_cfg, env_lookup));
    Ok(CliProviderResolution::Live(AssembledMessagesProvider {
        provider,
        call_config,
    }))
}

fn lookup_non_empty(env_lookup: &dyn EnvLookup, name: &str) -> Option<String> {
    env_lookup
        .get_env(name)
        .map(|(v, _)| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn preflight_api_key(
    env_lookup: &dyn EnvLookup,
    cred_ref: &CredentialRef,
) -> Result<(), HarnessError> {
    let env_name = cred_ref.as_str();
    let Some((raw, _src)) = env_lookup.get_env(env_name) else {
        return Err(HarnessError::new(
            ErrorCode::NotFound,
            format!("non-empty API key in environment variable `{env_name}`"),
            format!("missing API key environment variable `{env_name}`"),
            "harness-cli::provider_wiring::preflight_api_key (upstream: packages/llm/llm-deepseek/src/adapter.ts:115)",
            format!("export `{env_name}` with a valid API key before starting live provider mode"),
        ));
    };

    match normalize_api_key(&raw) {
        Ok(_secret_dropped_immediately) => Ok(()),
        Err(ApiKeyRejection::Empty) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("non-empty API key in environment variable `{env_name}`"),
            format!("environment variable `{env_name}` is empty or whitespace-only"),
            "harness-cli::provider_wiring::preflight_api_key (upstream: packages/credentials/credentials/src/api-key.ts:36)",
            format!("set `{env_name}` to a non-empty API key"),
        )),
        Err(ApiKeyRejection::IllegalCharacters) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("printable ASCII API key without whitespace in `{env_name}`"),
            format!("environment variable `{env_name}` contains illegal characters (value redacted)"),
            "harness-cli::provider_wiring::preflight_api_key (upstream: packages/credentials/credentials/src/api-key.ts:38)",
            format!("ensure `{env_name}` contains only printable ASCII characters (0x21..=0x7E)"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_core::{MemoryAgentSink, MemoryToolSink};
    use harness_settings::MemoryEnvLookup;

    #[test]
    fn empty_env_selects_offline_demo_mode() {
        let env = Arc::new(MemoryEnvLookup::new("test-empty"));
        let res = resolve_cli_provider(env).unwrap();
        assert!(matches!(res, CliProviderResolution::OfflineDemo));
    }

    #[test]
    fn complete_env_assembles_messages_provider_into_agent_loop_without_network_or_secret_leak() {
        let secret = "sk-cli-wiring-secret-do-not-leak-88776655";
        let env = Arc::new(
            MemoryEnvLookup::new("test-live")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "MY_DEEPSEEK_KEY")
                .with_var("MY_DEEPSEEK_KEY", secret),
        );

        let res = resolve_cli_provider(env).unwrap();
        let CliProviderResolution::Live(assembled) = res else {
            panic!("expected CliProviderResolution::Live");
        };

        assert_eq!(assembled.provider().provider_id(), DEFAULT_PROVIDER_ID);
        assert_eq!(
            assembled.messages_config().base_url().messages_url(),
            "https://api.deepseek.com/anthropic/v1/messages"
        );
        assert_eq!(assembled.messages_config().api_key_env().as_str(), "MY_DEEPSEEK_KEY");
        assert_eq!(assembled.call_config().provider, DEFAULT_PROVIDER_ID);
        assert_eq!(assembled.call_config().model, "deepseek-flash");

        // Debug representation of assembled provider & inner MessagesProvider MUST NEVER contain secret.
        let dbg_assembled = format!("{assembled:?}");
        assert!(dbg_assembled.contains("MY_DEEPSEEK_KEY"));
        assert!(dbg_assembled.contains("strict-webpki-ring"));
        assert!(!dbg_assembled.contains(secret));
        assert!(!dbg_assembled.contains("88776655"));

        // Inject MessagesProvider into AgentLoop and verify construction + explicit close (zero HTTP calls).
        let tools = ToolsService::new(Arc::new(MemoryToolSink::new()));
        let agent_sink = Arc::new(MemoryAgentSink::new());
        let dyn_provider: Arc<dyn LlmProvider> = assembled.into_llm_provider();
        assert_eq!(dyn_provider.provider_id(), DEFAULT_PROVIDER_ID);

        let agent_loop = assembled
            .build_agent_loop(tools, agent_sink, Some("System".to_owned()), 4)
            .unwrap();
        assert_eq!(agent_loop.status(), harness_core::AgentStatus::Idle);
        let summary = agent_loop.close();
        assert_eq!(summary.turns_run, 0);
    }

    #[test]
    fn deepseek_base_url_fallback_and_custom_provider_id_work() {
        let env = Arc::new(
            MemoryEnvLookup::new("test-fallback")
                .with_var(ENV_DEEPSEEK_BASE_URL, "http://127.0.0.1:18080")
                .with_var(ENV_LLM_MODEL, "deepseek-v4-pro")
                .with_var(ENV_LLM_API_KEY_ENV, "DEEPSEEK_API_KEY")
                .with_var(ENV_LLM_PROVIDER_ID, "deepseek-local")
                .with_var("DEEPSEEK_API_KEY", "sk-loopback-test-token"),
        );

        let CliProviderResolution::Live(assembled) = resolve_cli_provider(env).unwrap() else {
            panic!("expected Live");
        };
        assert_eq!(assembled.provider().provider_id(), "deepseek-local");
        assert_eq!(
            assembled.messages_config().base_url().messages_url(),
            "http://127.0.0.1:18080/v1/messages"
        );
        assert_eq!(assembled.call_config().model, "deepseek-v4-pro");
    }

    #[test]
    fn partial_env_fails_closed_with_structured_error() {
        // Missing model & api_key_env
        let env1 = Arc::new(
            MemoryEnvLookup::new("test-partial-1")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic"),
        );
        let err1 = resolve_cli_provider(env1).unwrap_err();
        assert_eq!(err1.code, ErrorCode::InvalidInput);
        assert!(err1.found.contains(ENV_LLM_MODEL));
        assert!(err1.found.contains(ENV_LLM_API_KEY_ENV));

        // Missing base_url
        let env2 = Arc::new(
            MemoryEnvLookup::new("test-partial-2")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "DEEPSEEK_API_KEY")
                .with_var("DEEPSEEK_API_KEY", "sk-test"),
        );
        let err2 = resolve_cli_provider(env2).unwrap_err();
        assert_eq!(err2.code, ErrorCode::InvalidInput);
        assert!(err2.found.contains(ENV_LLM_BASE_URL));
    }

    #[test]
    fn missing_or_invalid_referenced_api_key_fails_closed_without_leaking_secret() {
        // 1. Referenced env var not exported -> NotFound
        let env_missing = Arc::new(
            MemoryEnvLookup::new("test-no-key")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "MISSING_SECRET_ENV"),
        );
        let err = resolve_cli_provider(env_missing).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.found.contains("MISSING_SECRET_ENV"));

        // 2. Referenced env var empty -> InvalidInput
        let env_empty = Arc::new(
            MemoryEnvLookup::new("test-empty-key")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "EMPTY_KEY_ENV")
                .with_var("EMPTY_KEY_ENV", "   "),
        );
        let err_empty = resolve_cli_provider(env_empty).unwrap_err();
        assert_eq!(err_empty.code, ErrorCode::InvalidInput);
        assert!(err_empty.found.contains("EMPTY_KEY_ENV"));

        // 3. Referenced env var contains illegal chars -> InvalidInput, NEVER echoes value
        let bad_secret = "sk-illegal key with spaces-44332211";
        let env_illegal = Arc::new(
            MemoryEnvLookup::new("test-illegal-key")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "BAD_KEY_ENV")
                .with_var("BAD_KEY_ENV", bad_secret),
        );
        let err_illegal = resolve_cli_provider(env_illegal).unwrap_err();
        assert_eq!(err_illegal.code, ErrorCode::InvalidInput);
        assert!(err_illegal.found.contains("BAD_KEY_ENV"));
        assert!(!err_illegal.to_string().contains(bad_secret));
        assert!(!err_illegal.to_string().contains("44332211"));

        // 4. Passing a raw secret directly into HARNESSX_LLM_API_KEY_ENV -> InvalidInput, NEVER echoes secret
        let raw_secret = "sk-raw-secret-accidentally-in-env-name-77665544";
        let env_raw = Arc::new(
            MemoryEnvLookup::new("test-raw-secret-in-name")
                .with_var(ENV_LLM_BASE_URL, "https://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, raw_secret),
        );
        let err_raw = resolve_cli_provider(env_raw).unwrap_err();
        assert_eq!(err_raw.code, ErrorCode::InvalidInput);
        assert!(!err_raw.to_string().contains(raw_secret));
        assert!(!err_raw.to_string().contains("77665544"));
    }

    #[test]
    fn non_loopback_plaintext_http_base_url_is_rejected() {
        let env = Arc::new(
            MemoryEnvLookup::new("test-http-remote")
                .with_var(ENV_LLM_BASE_URL, "http://api.deepseek.com/anthropic")
                .with_var(ENV_LLM_MODEL, "deepseek-flash")
                .with_var(ENV_LLM_API_KEY_ENV, "DEEPSEEK_API_KEY")
                .with_var("DEEPSEEK_API_KEY", "sk-valid-key"),
        );
        let err = resolve_cli_provider(env).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("https://"));
    }
}
