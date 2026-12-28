//! Web capability seam runtime (`WebRuntime`): provider registries, route-aware provider
//! selection, `maxResults` enforcement, and readiness checks.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/web/web/src/index.ts:43-315` (`DEEPSEEK_MODEL_ROUTES`,
//!     `DEEPSEEK_ROUTE_SEARCH_PROVIDER`, `OTHER_ROUTE_SEARCH_PROVIDER`, `WebRuntimeConfig`,
//!     `WebRuntime`, `resolveProvider`, `selectedProviderReady`, `capSources`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`WebRuntime` owns
//!     zero ambient env reads or network I/O; explicit config + injected providers)
//! - **Own design (`own-design`)**:
//!   - Env overrides (`DSH_WEB_SEARCH_PROVIDER` / `DSH_WEB_FETCH_PROVIDER`) are passed explicitly
//!     via [`WebRuntimeConfig`] (no ambient `std::env::var` read inside pure seam logic).

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use crate::types::{
    WebError, WebFetchProvider, WebFetchRequest, WebFetchResult, WebProviderInfo, WebProviderList,
    WebSearchProvider, WebSearchRequest, WebSearchResult, WEB_DUPLICATE_PROVIDER,
    WEB_PROVIDER_AMBIGUOUS, WEB_PROVIDER_CONFIGURED_MISSING, WEB_PROVIDER_CONFIGURED_UNAVAILABLE,
    WEB_PROVIDER_UNAVAILABLE,
};

/// Provider routes of DeepSeek API-key and account models (`web/src/index.ts:53`).
pub const DEEPSEEK_MODEL_ROUTES: [&str; 2] = ["deepseek-official", "deepseek-account"];

/// Preferred search provider on DeepSeek model routes when none is configured (`web/src/index.ts:59`).
pub const DEEPSEEK_ROUTE_SEARCH_PROVIDER: &str = "deepseek-official";

/// Preferred search provider on non-DeepSeek routes and outside a model request (`web/src/index.ts:62`).
pub const OTHER_ROUTE_SEARCH_PROVIDER: &str = "deepseek-search-api";

/// Dynamic provider-selection configuration for [`WebRuntime`] (`web/src/index.ts:71-79`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WebRuntimeConfig {
    /// Explicit search provider id (equivalent to config or `$DSH_WEB_SEARCH_PROVIDER`).
    pub search_provider: Option<String>,
    /// Explicit fetch provider id (equivalent to config or `$DSH_WEB_FETCH_PROVIDER`).
    pub fetch_provider: Option<String>,
}

struct RuntimeState {
    config: WebRuntimeConfig,
    /// Ordered by registration to preserve deterministic `list_providers()` output.
    search_providers: Vec<Arc<dyn WebSearchProvider>>,
    fetch_providers: Vec<Arc<dyn WebFetchProvider>>,
}

/// Web access service coordinating search and fetch providers
/// (`upstream/dsh/packages/web/web/src/index.ts:99-260`).
pub struct WebRuntime {
    state: Mutex<RuntimeState>,
}

impl Default for WebRuntime {
    fn default() -> Self {
        Self::new(WebRuntimeConfig::default())
    }
}

impl WebRuntime {
    /// Create a [`WebRuntime`] with initial `config`.
    pub fn new(config: WebRuntimeConfig) -> Self {
        Self {
            state: Mutex::new(RuntimeState {
                config,
                search_providers: Vec::new(),
                fetch_providers: Vec::new(),
            }),
        }
    }

    /// Update provider selection config dynamically (takes effect on the next call, matching
    /// `Volatile` semantics in `web/src/index.ts:66-70`).
    pub fn set_config(&self, config: WebRuntimeConfig) {
        self.state.lock().expect("web runtime mutex poisoned").config = config;
    }

    /// Inspect current [`WebRuntimeConfig`].
    pub fn config(&self) -> WebRuntimeConfig {
        self.state
            .lock()
            .expect("web runtime mutex poisoned")
            .config
            .clone()
    }

    /// Register a search provider; rejects duplicate id with `WEB_DUPLICATE_PROVIDER`
    /// (`web/src/index.ts:126-128`).
    pub fn register_search_provider(
        &self,
        provider: Arc<dyn WebSearchProvider>,
    ) -> Result<(), WebError> {
        let mut st = self.state.lock().expect("web runtime mutex poisoned");
        let id = provider.id();
        if st.search_providers.iter().any(|p| p.id() == id) {
            return Err(WebError::new(
                WEB_DUPLICATE_PROVIDER,
                format!("unique search provider id `{id}`"),
                format!("a web provider with id \"{id}\" is already registered"),
                "harness-web::seam::WebRuntime::register_search_provider (upstream: packages/web/web/src/index.ts:141-143)",
                "unregister the existing provider before registering another with the same id",
            ));
        }
        st.search_providers.push(provider);
        Ok(())
    }

    /// Unregister a search provider by `id`.
    pub fn unregister_search_provider(&self, id: &str) -> bool {
        let mut st = self.state.lock().expect("web runtime mutex poisoned");
        if let Some(pos) = st.search_providers.iter().position(|p| p.id() == id) {
            st.search_providers.remove(pos);
            true
        } else {
            false
        }
    }

    /// Register a fetch provider; rejects duplicate id with `WEB_DUPLICATE_PROVIDER`
    /// (`web/src/index.ts:137-139`).
    pub fn register_fetch_provider(
        &self,
        provider: Arc<dyn WebFetchProvider>,
    ) -> Result<(), WebError> {
        let mut st = self.state.lock().expect("web runtime mutex poisoned");
        let id = provider.id();
        if st.fetch_providers.iter().any(|p| p.id() == id) {
            return Err(WebError::new(
                WEB_DUPLICATE_PROVIDER,
                format!("unique fetch provider id `{id}`"),
                format!("a web provider with id \"{id}\" is already registered"),
                "harness-web::seam::WebRuntime::register_fetch_provider (upstream: packages/web/web/src/index.ts:141-143)",
                "unregister the existing provider before registering another with the same id",
            ));
        }
        st.fetch_providers.push(provider);
        Ok(())
    }

    /// Unregister a fetch provider by `id`.
    pub fn unregister_fetch_provider(&self, id: &str) -> bool {
        let mut st = self.state.lock().expect("web runtime mutex poisoned");
        if let Some(pos) = st.fetch_providers.iter().position(|p| p.id() == id) {
            st.fetch_providers.remove(pos);
            true
        } else {
            false
        }
    }

    /// List all registered search and fetch providers in registration order (unfiltered by
    /// availability; `web/src/index.ts:163-168`).
    pub fn list_providers(&self) -> WebProviderList {
        let st = self.state.lock().expect("web runtime mutex poisoned");
        WebProviderList {
            search: st
                .search_providers
                .iter()
                .map(|p| WebProviderInfo {
                    id: p.id().to_owned(),
                    title: p.title().map(str::to_owned),
                    description: p.description().cloned(),
                })
                .collect(),
            fetch: st
                .fetch_providers
                .iter()
                .map(|p| WebProviderInfo {
                    id: p.id().to_owned(),
                    title: p.title().map(str::to_owned),
                    description: p.description().cloned(),
                })
                .collect(),
        }
    }

    /// Run one search through the selected provider and enforce `request.max_results`
    /// (`web/src/index.ts:195-198`).
    pub fn search(
        &self,
        request: &WebSearchRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<WebSearchResult, WebError> {
        let provider = self.select_search_provider(request.llm_provider.as_deref())?;
        let result = provider.search(request, abort)?;
        Ok(cap_sources(result, request.max_results))
    }

    /// Whether the selected search provider can authenticate for `llm_provider`.
    /// Selection failure answers `Ok(true)` because `search()` surfaces the selection error
    /// directly (`web/src/index.ts:209-211,278-283`).
    pub fn search_ready(&self, llm_provider: Option<&str>) -> Result<bool, WebError> {
        let Ok(provider) = self.select_search_provider(llm_provider) else {
            return Ok(true);
        };
        provider.ready(llm_provider)
    }

    /// Retrieve one URL through the selected fetch provider (`web/src/index.ts:237-239`).
    pub fn fetch(
        &self,
        request: &WebFetchRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<WebFetchResult, WebError> {
        let provider = self.select_fetch_provider()?;
        provider.fetch(request, abort)
    }

    /// Whether the selected fetch provider can authenticate for `llm_provider`
    /// (`web/src/index.ts:250-252`).
    pub fn fetch_ready(&self, llm_provider: Option<&str>) -> Result<bool, WebError> {
        let Ok(provider) = self.select_fetch_provider() else {
            return Ok(true);
        };
        provider.ready(llm_provider)
    }

    fn select_search_provider(
        &self,
        llm_provider: Option<&str>,
    ) -> Result<Arc<dyn WebSearchProvider>, WebError> {
        let st = self.state.lock().expect("web runtime mutex poisoned");
        let preferred_id = match llm_provider {
            Some(route) if DEEPSEEK_MODEL_ROUTES.contains(&route) => {
                Some(DEEPSEEK_ROUTE_SEARCH_PROVIDER)
            }
            _ => Some(OTHER_ROUTE_SEARCH_PROVIDER),
        };
        resolve_provider(
            st.config.search_provider.as_deref(),
            &st.search_providers,
            preferred_id,
            |p| p.id(),
            |p| p.available(),
        )
    }

    fn select_fetch_provider(&self) -> Result<Arc<dyn WebFetchProvider>, WebError> {
        let st = self.state.lock().expect("web runtime mutex poisoned");
        resolve_provider(
            st.config.fetch_provider.as_deref(),
            &st.fetch_providers,
            None,
            |p| p.id(),
            |p| p.available(),
        )
    }
}

fn resolve_provider<T, FId, FAvail>(
    configured_id: Option<&str>,
    providers: &[Arc<T>],
    preferred_id: Option<&str>,
    id_of: FId,
    available_of: FAvail,
) -> Result<Arc<T>, WebError>
where
    T: ?Sized,
    FId: Fn(&T) -> &str,
    FAvail: Fn(&T) -> bool,
{
    let location =
        "harness-web::seam::resolve_provider (upstream: packages/web/web/src/index.ts:286-309)";
    if let Some(cfg_id) = configured_id {
        let Some(provider) = providers.iter().find(|p| id_of(p.as_ref()) == cfg_id) else {
            return Err(WebError::new(
                WEB_PROVIDER_CONFIGURED_MISSING,
                format!("registered web provider `{cfg_id}`"),
                format!("configured web provider \"{cfg_id}\" is not registered"),
                location,
                "register the configured web provider or clear the provider pin",
            ));
        };
        if !available_of(provider.as_ref()) {
            return Err(WebError::new(
                WEB_PROVIDER_CONFIGURED_UNAVAILABLE,
                format!("available web provider `{cfg_id}`"),
                format!("configured web provider \"{cfg_id}\" is registered but unavailable"),
                location,
                "enable or configure credentials for the pinned web provider",
            ));
        }
        return Ok(Arc::clone(provider));
    }

    let usable: Vec<&Arc<T>> = providers
        .iter()
        .filter(|p| available_of(p.as_ref()))
        .collect();
    if let Some(pref) = preferred_id {
        if let Some(preferred) = usable.iter().find(|p| id_of(p.as_ref()) == pref) {
            return Ok(Arc::clone(preferred));
        }
    }
    match usable.as_slice() {
        [] => Err(WebError::new(
            WEB_PROVIDER_UNAVAILABLE,
            "at least one usable web provider",
            "no usable web provider is registered",
            location,
            "register an available search or fetch provider",
        )),
        [single] => Ok(Arc::clone(single)),
        many => {
            let ids: Vec<&str> = many.iter().map(|p| id_of(p.as_ref())).collect();
            Err(WebError::new(
                WEB_PROVIDER_AMBIGUOUS,
                "single usable web provider or explicit provider config",
                format!(
                    "multiple usable web providers are registered ({}); configure one explicitly",
                    ids.join(", ")
                ),
                location,
                "set WebRuntimeConfig search_provider / fetch_provider to disambiguate",
            ))
        }
    }
}

/// Enforce `max_results` on a search result (`web/src/index.ts:312-315`).
pub fn cap_sources(mut result: WebSearchResult, max_results: Option<usize>) -> WebSearchResult {
    if let Some(cap) = max_results {
        if result.sources.len() > cap {
            result.sources.truncate(cap);
            result.truncated = true;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::WebSearchSource;

    struct MockSearch {
        id: String,
        avail: bool,
        ready_val: bool,
        source_count: usize,
    }

    impl WebSearchProvider for MockSearch {
        fn id(&self) -> &str {
            &self.id
        }
        fn available(&self) -> bool {
            self.avail
        }
        fn ready(&self, _llm_provider: Option<&str>) -> Result<bool, WebError> {
            Ok(self.ready_val)
        }
        fn search(
            &self,
            request: &WebSearchRequest,
            _abort: Option<&AtomicBool>,
        ) -> Result<WebSearchResult, WebError> {
            let sources = (0..self.source_count)
                .map(|i| WebSearchSource {
                    url: format!("https://{}.test/{i}", self.id),
                    title: Some(format!("{}: {}", self.id, request.query)),
                    snippet: None,
                    summary: None,
                    published_at: None,
                })
                .collect();
            Ok(WebSearchResult {
                content: Some(self.id.clone()),
                sources,
                truncated: false,
            })
        }
    }

    #[test]
    fn provider_selection_route_preference_ambiguity_and_source_capping() {
        let rt = WebRuntime::default();

        // Empty registry -> WEB_PROVIDER_UNAVAILABLE, search_ready -> true
        assert!(rt.search_ready(None).unwrap());
        let err = rt
            .search(
                &WebSearchRequest {
                    query: "rust".to_owned(),
                    max_results: Some(5),
                    llm_provider: None,
                },
                None,
            )
            .unwrap_err();
        assert_eq!(err.web_code(), WEB_PROVIDER_UNAVAILABLE);

        // Register deepseek-official and deepseek-search-api
        rt.register_search_provider(Arc::new(MockSearch {
            id: "deepseek-official".to_owned(),
            avail: true,
            ready_val: false,
            source_count: 5,
        }))
        .unwrap();
        // Duplicate id rejected
        let dup = rt
            .register_search_provider(Arc::new(MockSearch {
                id: "deepseek-official".to_owned(),
                avail: true,
                ready_val: true,
                source_count: 1,
            }))
            .unwrap_err();
        assert_eq!(dup.web_code(), WEB_DUPLICATE_PROVIDER);

        rt.register_search_provider(Arc::new(MockSearch {
            id: "deepseek-search-api".to_owned(),
            avail: true,
            ready_val: true,
            source_count: 5,
        }))
        .unwrap();

        // Route deepseek-official prefers deepseek-official (ready=false)
        assert!(!rt.search_ready(Some("deepseek-official")).unwrap());
        let res_ds = rt
            .search(
                &WebSearchRequest {
                    query: "q".to_owned(),
                    max_results: Some(2),
                    llm_provider: Some("deepseek-account".to_owned()),
                },
                None,
            )
            .unwrap();
        assert_eq!(res_ds.content.as_deref(), Some("deepseek-official"));
        assert_eq!(res_ds.sources.len(), 2);
        assert!(res_ds.truncated);

        // Non-DeepSeek route prefers deepseek-search-api (ready=true)
        assert!(rt.search_ready(Some("openai")).unwrap());
        let res_other = rt
            .search(
                &WebSearchRequest {
                    query: "q".to_owned(),
                    max_results: None,
                    llm_provider: Some("openai".to_owned()),
                },
                None,
            )
            .unwrap();
        assert_eq!(res_other.content.as_deref(), Some("deepseek-search-api"));
        assert!(!res_other.truncated);

        // Configured missing / unavailable
        rt.set_config(WebRuntimeConfig {
            search_provider: Some("missing".to_owned()),
            fetch_provider: None,
        });
        assert_eq!(
            rt.search(
                &WebSearchRequest {
                    query: "q".to_owned(),
                    max_results: None,
                    llm_provider: None,
                },
                None
            )
            .unwrap_err()
            .web_code(),
            WEB_PROVIDER_CONFIGURED_MISSING
        );

        // Two arbitrary non-preferred usable providers -> WEB_PROVIDER_AMBIGUOUS
        let rt2 = WebRuntime::default();
        rt2.register_search_provider(Arc::new(MockSearch {
            id: "alpha".to_owned(),
            avail: true,
            ready_val: true,
            source_count: 1,
        }))
        .unwrap();
        rt2.register_search_provider(Arc::new(MockSearch {
            id: "beta".to_owned(),
            avail: true,
            ready_val: true,
            source_count: 1,
        }))
        .unwrap();
        assert_eq!(
            rt2.search(
                &WebSearchRequest {
                    query: "q".to_owned(),
                    max_results: None,
                    llm_provider: None,
                },
                None
            )
            .unwrap_err()
            .web_code(),
            WEB_PROVIDER_AMBIGUOUS
        );
    }
}
