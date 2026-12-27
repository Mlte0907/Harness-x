//! `MessagesProvider` implementing `harness_llm::LlmProvider` over `ureq` + `rustls` (`ring`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/adapter.ts:110-195` (credential resolution
//!     fail-closed `MISSING_CREDENTIAL`, POST `{messagesApiRoot}/messages`, headers `content-type`,
//!     `accept`, `anthropic-version`, auth header, `redirect: 'error'`, non-2xx handling, SSE
//!     streaming response)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:36-41` (`normalizeApiKey`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (injectable `EnvLookup` for deterministic testing;
//!     edge-isolated real TLS/env I/O)
//!   - `upstream/blood-guide/packages.txt:15-30,103` (strict TLS verification with zero bypass;
//!     secrets never enter Debug/errors/logs)
//!   - `AGENTS.md` §4 Invariants #1, #2, #3 & §5
//! - **Own design (`own-design`)**:
//!   - Synchronous `ureq::Agent` configured once with explicit `rustls::crypto::ring`
//!     `CryptoProvider` and `RootCerts::WebPki`, `max_redirects(0)`, `http_status_as_error(false)`,
//!     `https_only(!is_loopback)`, and bounded streaming body read.

use std::fmt;
use std::io::Read;
use std::sync::{Arc, OnceLock};

use harness_llm::{
    CompletionRequest, CompletionResponse, LlmError, LlmFailureCode, LlmProvider,
    ResolvedRetryPolicy, SseParser,
};
use harness_settings::{normalize_api_key, ApiKeyRejection, EnvLookup, SecretValue};
use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::Agent;

use crate::config::{MessagesConfig, ANTHROPIC_VERSION};
use crate::error::{
    classify_http_error, extract_response_identity, map_ureq_error, redirect_rejected_error,
};
use crate::serialize::serialize_request;
use crate::translate::MessagesSseTranslator;

const READ_CHUNK_SIZE: usize = 8 * 1024;

static RING_CRYPTO_PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();

/// Install (once) and return the explicit `rustls` `ring` [`rustls::crypto::CryptoProvider`].
///
/// Guarantees no `aws-lc-sys` C build dependency and deterministic TLS provider initialization.
pub(crate) fn ring_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    RING_CRYPTO_PROVIDER
        .get_or_init(|| {
            // Dependency audit (`M1.5-batch2.yaml`): explicitly pin `ring` CryptoProvider to avoid
            // pulling in the `aws-lc-sys` C/CMake build chain.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            // Install as process default if not yet installed; ignore Err if already set.
            let _ = provider.clone().install_default();
            Arc::new(provider)
        })
        .clone()
}

/// Build the hardened [`TlsConfig`] with explicit `ring` provider and `WebPki` root certificates.
///
/// Certificate verification is ALWAYS enabled (`disable_verification` is never exposed or enabled).
pub(crate) fn build_tls_config() -> TlsConfig {
    TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(ring_crypto_provider())
        .build()
}

/// Process-environment [`EnvLookup`] reading `std::env::var` at request time (edge transport only).
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessEnvLookup;

impl EnvLookup for ProcessEnvLookup {
    fn get_env(&self, name: &str) -> Option<(String, String)> {
        std::env::var(name).ok().map(|v| (v, "process-env".to_owned()))
    }
}

/// Real TLS HTTP/SSE Messages API implementation of [`harness_llm::LlmProvider`].
///
/// - API keys are NEVER stored on the struct; only the env var name (`CredentialRef`) is held,
///   and the value is resolved lazily on each [`Self::complete`] call.
/// - TLS certificate verification cannot be disabled.
/// - HTTP redirects are refused (`max_redirects(0)` + 3xx rejection).
pub struct MessagesProvider {
    config: MessagesConfig,
    agent: Agent,
    env_lookup: Arc<dyn EnvLookup>,
}

impl MessagesProvider {
    /// Create a [`MessagesProvider`] reading its configured credential env var from the process
    /// environment at each [`LlmProvider::complete`] call.
    pub fn new(config: MessagesConfig) -> Self {
        Self::with_env_lookup(config, Arc::new(ProcessEnvLookup))
    }

    /// Create a [`MessagesProvider`] with an injected [`EnvLookup`] (e.g. `MemoryEnvLookup` for
    /// deterministic parallel tests without mutating process-global environment variables).
    pub fn with_env_lookup(config: MessagesConfig, env_lookup: Arc<dyn EnvLookup>) -> Self {
        let tls_config = build_tls_config();
        let mut builder = Agent::config_builder()
            .tls_config(tls_config)
            .https_only(!config.base_url().is_loopback())
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_connect(Some(config.connect_timeout()))
            .timeout_per_read(Some(config.read_timeout()))
            .timeout_global(Some(config.total_timeout()));

        // Bypass ambient HTTP(S)_PROXY env vars for local loopback testing endpoints.
        if config.base_url().is_loopback() {
            builder = builder.proxy(None);
        }

        let agent: Agent = builder.build().into();
        Self {
            config,
            agent,
            env_lookup,
        }
    }

    /// Borrow the validated [`MessagesConfig`].
    pub fn config(&self) -> &MessagesConfig {
        &self.config
    }

    /// Resolve and validate the API key from the configured env var name (fail-closed).
    fn resolve_api_key(&self) -> Result<SecretValue, LlmError> {
        let env_name = self.config.api_key_env().as_str();
        let Some((raw, _source)) = self.env_lookup.get_env(env_name) else {
            return Err(LlmError::new(
                LlmFailureCode::MissingCredential,
                format!(
                    "missing API key in environment variable `{env_name}` for provider `{}`",
                    self.config.provider_id()
                ),
                "harness-transport::provider::MessagesProvider::resolve_api_key (upstream: packages/llm/llm-deepseek/src/adapter.ts:115)",
                format!("export `{env_name}` with a valid API key before invoking completion"),
            ));
        };

        normalize_api_key(&raw).map_err(|rejection| match rejection {
            ApiKeyRejection::Empty => LlmError::new(
                LlmFailureCode::MissingCredential,
                format!(
                    "environment variable `{env_name}` is empty for provider `{}`",
                    self.config.provider_id()
                ),
                "harness-transport::provider::MessagesProvider::resolve_api_key (upstream: packages/credentials/credentials/src/api-key.ts:36)",
                format!("set `{env_name}` to a non-empty API key"),
            ),
            ApiKeyRejection::IllegalCharacters => LlmError::new(
                LlmFailureCode::InvalidCredential,
                format!(
                    "environment variable `{env_name}` contains illegal API key characters (value redacted)"
                ),
                "harness-transport::provider::MessagesProvider::resolve_api_key (upstream: packages/credentials/credentials/src/api-key.ts:38)",
                format!("ensure `{env_name}` contains only printable ASCII characters without spaces"),
            ),
        })
    }
}

impl fmt::Debug for MessagesProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessagesProvider")
            .field("config", &self.config)
            .field("tls_verification", &"strict-webpki-ring")
            .field("api_key", &"[ENV_REF_ONLY]")
            .finish()
    }
}

impl LlmProvider for MessagesProvider {
    fn provider_id(&self) -> &str {
        self.config.provider_id()
    }

    fn retry_policy(&self) -> ResolvedRetryPolicy {
        self.config.retry_policy().clone()
    }

    fn complete(&self, request: &CompletionRequest) -> Result<CompletionResponse, LlmError> {
        request.config.validate()?;

        // 1. Fail-closed credential lookup BEFORE any network I/O.
        let secret = self.resolve_api_key()?;

        // 2. Serialize and validate request body BEFORE any network I/O.
        let body_bytes = serialize_request(request, self.config.default_max_tokens())?;

        // 3. Dispatch POST {messagesApiRoot(base_url)}/messages (`adapter.ts:144,158-174`).
        let mut req_builder = self
            .agent
            .post(self.config.base_url().messages_url())
            .header("content-type", "application/json")
            .header("accept", "text/event-stream")
            .header("anthropic-version", ANTHROPIC_VERSION)
            .header("x-api-key", secret.expose_secret());

        if let Some(ref sid) = request.session_id {
            req_builder = req_builder.header("x-deepseek-harness-session-id", sid.as_str());
        }

        let mut response = req_builder
            .send(&body_bytes)
            .map_err(|err| map_ureq_error(err, None, Some(&secret)))?;

        let status = response.status().as_u16();
        let identity = extract_response_identity(response.headers());

        // 4. Reject redirects (`adapter.ts:159` `redirect: 'error'`).
        if (300..400).contains(&status) {
            return Err(redirect_rejected_error(status, &identity));
        }

        // 5. Classify non-2xx HTTP errors with bounded body read + secret redaction.
        if !(200..300).contains(&status) {
            let max_err = self.config.max_error_body_bytes();
            let mut err_buf = Vec::new();
            let _ = response
                .body_mut()
                .as_reader()
                .take(max_err as u64)
                .read_to_end(&mut err_buf);
            return Err(classify_http_error(
                status,
                response.headers(),
                &err_buf,
                &identity,
                Some(&secret),
            ));
        }

        // 6. Stream 2xx SSE body incrementally through `harness_llm::SseParser` -> `Assembler`.
        let mut parser = SseParser::new();
        let mut translator = MessagesSseTranslator::new(
            self.config.provider_id(),
            &request.config.model,
            identity.clone(),
        );
        let max_bytes = self.config.max_response_bytes();
        let mut total_read: usize = 0;
        let mut chunk_buf = [0u8; READ_CHUNK_SIZE];
        let mut reader = response.body_mut().as_reader();

        loop {
            let n = match reader.read(&mut chunk_buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(io_err) => {
                    let ureq_err = ureq::Error::from(io_err);
                    return Err(map_ureq_error(ureq_err, Some(&identity), Some(&secret)));
                }
            };

            total_read = total_read.saturating_add(n);
            if total_read > max_bytes {
                return Err(identity.apply(LlmError::new(
                    LlmFailureCode::InvalidResponse,
                    format!(
                        "DeepSeek Messages SSE response exceeded max_response_bytes limit ({max_bytes} bytes)"
                    ),
                    "harness-transport::provider::MessagesProvider::complete",
                    "inspect provider stream or raise max_response_bytes within ceiling",
                )));
            }

            let frames = parser
                .push_bytes(&chunk_buf[..n])
                .map_err(|e| identity.apply(e))?;
            for frame in frames {
                translator.push_sse_event(&frame, Some(&secret))?;
                if translator.is_stopped() {
                    break;
                }
            }
            if translator.is_stopped() {
                break;
            }
        }

        if !translator.is_stopped() {
            parser.finish().map_err(|e| identity.apply(e))?;
        }

        translator.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_settings::MemoryEnvLookup;

    #[test]
    fn tls_config_uses_explicit_ring_provider_and_never_disables_verification() {
        let tls = build_tls_config();
        assert_eq!(tls.provider(), TlsProvider::Rustls);
        assert!(!tls.disable_verification());
        assert!(tls.unversioned_rustls_crypto_provider().is_some());
    }

    #[test]
    fn provider_debug_never_contains_secret_key() {
        let secret = "sk-super-secret-plaintext-99999999";
        let cfg = MessagesConfig::new("https://api.deepseek.com/anthropic", "MY_API_KEY").unwrap();
        let lookup = Arc::new(MemoryEnvLookup::new("test").with_var("MY_API_KEY", secret));
        let provider = MessagesProvider::with_env_lookup(cfg, lookup);

        let dbg = format!("{provider:?}");
        assert!(dbg.contains("MY_API_KEY"));
        assert!(!dbg.contains(secret));
        assert!(!dbg.contains("99999999"));
    }
}
