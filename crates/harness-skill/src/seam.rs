//! Skill capability seam, types, XML framing renderer, and layered [`SkillRegistry`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill/src/index.ts:24-290` (`SKILL_NAME`, `isSkillName`,
//!     `BUNDLED_SKILL_RANK`, `RUNTIME_PROVIDER`, `RUNTIME_RANK`, `SkillSource`,
//!     `SkillResourceBase`, `SkillInvocationPolicy`, `SkillSummary`, `SkillCandidate`,
//!     `SkillDefinition`, `SkillRegistration`, `SkillLookupOptions`, `SkillViewOptions`,
//!     `isModelInvocable`, `isUserInvocable`, `SkillInvocationSource`, `renderSkillContent`,
//!     `escapeText`, `SkillCatalogSnapshot`, `SkillProviderObservation`, `SkillProvider`)
//!   - `upstream/dsh/packages/skill/skill/src/index.ts:331-894` (`SkillLayer`, `SkillRegistry`,
//!     layered shadowing, within-layer `(rank, providerOrder, localOrder)` tiebreak, bounded
//!     collect cache, remote lookup cache bypass, candidate/definition validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`SkillRegistry`
//!     performs zero ambient I/O; concrete providers own discovery and loading)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `SkillResourceBase`, `SkillLocator`)
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` trait (`SkillProvider: Send + Sync`) and `RwLock`/`Mutex`-backed
//!     `SkillRegistry` replacing Cordis `Service` / `ScopedLayers` / `AbortSignal` / `WeakMap`.
//!   - Scope layering uses explicit `SkillScopeId` handles with optional parent chain (`define_scope`)
//!     so global -> ancestor -> exact scope shadowing matches DSH `collectFresh` (`index.ts:536-545`).
//!   - `SkillLocator` is a typed enum (`File`, `Runtime`, `Opaque(SettingValue)`) rather than JS
//!     `unknown`, avoiding dynamic downcasting while remaining extensible.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_settings::SettingValue;

use crate::error::SkillError;

/// Default maximum number of completed collect-cache entries kept in memory
/// (`upstream/dsh/packages/skill/skill/src/index.ts:25`).
pub const DEFAULT_COLLECT_CACHE_ENTRIES: usize = 128;

/// Reserved provider name owned by the registry for runtime skill registrations
/// (`upstream/dsh/packages/skill/skill/src/index.ts:27`).
pub const RUNTIME_PROVIDER: &str = "runtime";

/// Precedence rank for runtime skills (outranked by project skills 100/200, outranks custom/user
/// 300/400/500/600; `upstream/dsh/packages/skill/skill/src/index.ts:28`).
pub const RUNTIME_RANK: i32 = 250;

/// Standard precedence rank for packaged/bundled skill providers
/// (`upstream/dsh/packages/skill/skill/src/index.ts:31`).
pub const BUNDLED_SKILL_RANK: i32 = 600;

/// Return whether `name` matches the public kebab-case skill-name grammar
/// `/^[a-z0-9]+(?:-[a-z0-9]+)*$/`
/// (`upstream/dsh/packages/skill/skill/src/index.ts:24,38-40`).
pub fn is_skill_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let mut prev_hyphen = true; // disallows leading '-'
    for b in name.bytes() {
        if b == b'-' {
            if prev_hyphen {
                return false; // leading or consecutive '--'
            }
            prev_hyphen = true;
        } else if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_hyphen = false;
        } else {
            return false;
        }
    }
    !prev_hyphen // disallows trailing '-'
}

/// Origin bucket for a skill contribution (prompt-visible metadata, not precedence by itself;
/// `upstream/dsh/packages/skill/skill/src/index.ts:43`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SkillSource {
    ProjectDsh,
    ProjectAgents,
    Runtime,
    UserDsh,
    UserAgents,
    Custom,
    Bundled,
    Other(String),
}

impl SkillSource {
    /// Canonical lowercase string matching DSH `SkillSource`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::ProjectDsh => "project-dsh",
            Self::ProjectAgents => "project-agents",
            Self::Runtime => "runtime",
            Self::UserDsh => "user-dsh",
            Self::UserAgents => "user-agents",
            Self::Custom => "custom",
            Self::Bundled => "bundled",
            Self::Other(s) => s.as_str(),
        }
    }
}

/// Provider-specific base used by loaded skill bodies to resolve relative resources
/// (`upstream/dsh/packages/skill/skill/src/index.ts:50-53`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillResourceBase {
    /// Directory holding the skill; `host` names a non-local execution host when present.
    Directory { path: String, host: Option<String> },
    /// Base URL for remote skill resources.
    Url { url: String },
    /// Provider-managed opaque resource description.
    Opaque { description: String },
}

/// Invocation controls shared by skill discovery consumers
/// (`upstream/dsh/packages/skill/skill/src/index.ts:56-61`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SkillInvocationPolicy {
    /// Whether model-facing catalogs and the `skill` tool include this skill.
    pub model_invocable: bool,
    /// Whether human-facing `/name` command invocations include this skill.
    pub user_invocable: bool,
}

impl Default for SkillInvocationPolicy {
    fn default() -> Self {
        Self {
            model_invocable: true,
            user_invocable: true,
        }
    }
}

/// Return whether a skill may be advertised to and loaded by a model
/// (`upstream/dsh/packages/skill/skill/src/index.ts:138-140`).
pub const fn is_model_invocable(policy: SkillInvocationPolicy) -> bool {
    policy.model_invocable
}

/// Return whether a skill may be advertised to and loaded by a human-facing command
/// (`upstream/dsh/packages/skill/skill/src/index.ts:147-149`).
pub const fn is_user_invocable(policy: SkillInvocationPolicy) -> bool {
    policy.user_invocable
}

/// Invocation-neutral skill metadata returned by `SkillRegistry::list`
/// (`upstream/dsh/packages/skill/skill/src/index.ts:64-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillSummary {
    /// Absolute instruction file path when supplied by the provider; absent for virtual skills.
    pub path: Option<String>,
    /// Kebab-case identifier used to address the skill.
    pub name: String,
    /// Short routing description shown by discovery consumers.
    pub description: String,
    /// Optional extra routing guidance.
    pub when_to_use: Option<String>,
    /// Resolved model and user invocation controls.
    pub invocation: SkillInvocationPolicy,
    /// Discovery source that produced this winning skill.
    pub source: SkillSource,
    /// Provider that owns this skill body.
    pub provider: String,
    /// Provider-specific base for relative resources.
    pub resource_base: Option<SkillResourceBase>,
}

/// Typed locator carried on a [`SkillCandidate`] and passed back to `SkillProvider::get`
/// (`own-design`, replacing JS `locator: unknown` in `index.ts:87`).
#[derive(Debug, Clone, PartialEq)]
pub enum SkillLocator {
    /// Local or execution-host file locator (`skill-filesystem/src/index.ts:130-135`).
    File {
        path: String,
        directory: String,
        host: Option<String>,
    },
    /// In-memory runtime skill registered via `SkillRegistry::register`.
    Runtime(Box<SkillDefinition>),
    /// Arbitrary JSON-shaped locator for custom providers.
    Opaque(SettingValue),
}

/// Provider catalog entry used by the registry to merge and later load skills
/// (`upstream/dsh/packages/skill/skill/src/index.ts:83-90`).
#[derive(Debug, Clone, PartialEq)]
pub struct SkillCandidate {
    /// Invocation-neutral summary fields.
    pub summary: SkillSummary,
    /// Lower ranks win duplicate skill names before provider registration order is considered.
    pub rank: i32,
    /// Provider-owned locator passed back to `SkillProvider::get`.
    pub locator: SkillLocator,
    /// Parsed optional metadata object from frontmatter.
    pub metadata: Option<BTreeMap<String, SettingValue>>,
}

/// Complete parsed skill definition including markdown body loaded by `SkillRegistry::get`
/// (`upstream/dsh/packages/skill/skill/src/index.ts:93-98`).
#[derive(Debug, Clone, PartialEq)]
pub struct SkillDefinition {
    /// Invocation-neutral summary fields.
    pub summary: SkillSummary,
    /// Markdown instruction body after frontmatter removal.
    pub content: String,
    /// Parsed optional metadata object from frontmatter.
    pub metadata: Option<BTreeMap<String, SettingValue>>,
}

/// Runtime skill contribution accepted by [`SkillRegistry::register`]
/// (`upstream/dsh/packages/skill/skill/src/index.ts:101-106`).
#[derive(Debug, Clone, PartialEq)]
pub struct SkillRegistration {
    pub path: Option<String>,
    pub name: String,
    pub description: String,
    pub when_to_use: Option<String>,
    pub invocation: Option<SkillInvocationPolicy>,
    pub source: SkillSource,
    pub provider: Option<String>,
    pub resource_base: Option<SkillResourceBase>,
    pub content: String,
    pub metadata: Option<BTreeMap<String, SettingValue>>,
}

/// Opaque scope identifier used for layered registry shadowing (`own-design`, modeling DSH
/// `ScopeKey` in `index.ts:134,364`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SkillScopeId(u64);

impl SkillScopeId {
    /// Numeric identifier for diagnostics/cache keys.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

/// Caller context used for cwd-sensitive and abortable provider work
/// (`upstream/dsh/packages/skill/skill/src/index.ts:109-124`).
#[derive(Debug, Clone, Default)]
pub struct SkillLookupOptions {
    /// Workspace selector for the current lookup.
    pub cwd: Option<PathBuf>,
    /// Handle of a non-local execution host; `None` for the local host.
    pub host: Option<String>,
    /// Whether `host` is the agent's only machine (ignored when `host` is `None`).
    pub host_is_only_machine: bool,
    /// Optional cooperative cancellation flag.
    pub abort: Option<Arc<AtomicBool>>,
}

impl SkillLookupOptions {
    /// Returns `true` if cancellation was requested.
    pub fn is_aborted(&self) -> bool {
        self.abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }
}

/// Registry read options: provider lookup context plus the viewing scope
/// (`upstream/dsh/packages/skill/skill/src/index.ts:132-135`).
#[derive(Debug, Clone, Default)]
pub struct SkillViewOptions {
    /// Lookup options forwarded to providers.
    pub lookup: SkillLookupOptions,
    /// Viewing scope (the calling agent); `None` reads the global layer alone.
    pub scope: Option<SkillScopeId>,
}

/// Durable source metadata for a user-explicit `/name` skill invocation injection
/// (`upstream/dsh/packages/skill/skill/src/index.ts:159-164`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillInvocationSource {
    /// Invoked skill name, validated user-invocable at the injecting boundary.
    pub name: String,
}

impl SkillInvocationSource {
    /// Fixed durable source kind string (`"skill-invocation"`).
    pub const KIND: &'static str = "skill-invocation";
    /// Fixed context form (`"instructions"`).
    pub const FORM: &'static str = "instructions";
}

/// Escape model-facing prose embedded inside skill markup so provider-supplied text cannot open
/// or close framing tags (`upstream/dsh/packages/skill/skill/src/index.ts:244-246`).
pub fn escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c => out.push(c),
        }
    }
    out
}

fn escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '<' => out.push_str("&lt;"),
            c => out.push(c),
        }
    }
    out
}

fn host_suffix(host: Option<&str>) -> String {
    match host {
        None => String::new(),
        Some(h) => {
            let quoted = SettingValue::String(h.to_owned())
                .to_json_string()
                .expect("JSON string serialization is infallible");
            format!(" on host {}", escape_text(&quoted))
        }
    }
}

fn render_resource_hint(provider: &str, resource_base: Option<&SkillResourceBase>) -> [String; 2] {
    match resource_base {
        None => [
            format!(
                "Resources for this skill are managed by provider \"{}\".",
                escape_text(provider)
            ),
            "Load referenced resources only as needed.".to_owned(),
        ],
        Some(SkillResourceBase::Directory { path, host }) => [
            format!(
                "Base directory for this skill: {}{}",
                escape_text(path),
                host_suffix(host.as_deref())
            ),
            "Resolve relative paths mentioned by this skill against the base directory before using them. Load referenced resources only as needed.".to_owned(),
        ],
        Some(SkillResourceBase::Url { url }) => [
            format!("Base URL for this skill: {}", escape_text(url)),
            "Resolve relative URLs mentioned by this skill against the base URL before using them. Load referenced resources only as needed.".to_owned(),
        ],
        Some(SkillResourceBase::Opaque { description }) => [
            format!("Resources for this skill: {}", escape_text(description)),
            "Load referenced resources only as needed.".to_owned(),
        ],
    }
}

/// Render one loaded skill into the canonical `<skill_content>` block shared by the `skill` tool
/// result and user-explicit `/name` injection
/// (`upstream/dsh/packages/skill/skill/src/index.ts:182-194`).
pub fn render_skill_content(
    name: &str,
    provider: &str,
    resource_base: Option<&SkillResourceBase>,
    content: &str,
) -> String {
    let hint = render_resource_hint(provider, resource_base);
    format!(
        "<skill_content name=\"{}\">\n<skill_resources>\n{}\n{}\n</skill_resources>\n\n<skill_instructions>\n{}\n</skill_instructions>\n</skill_content>",
        escape_attr(name),
        hint[0],
        hint[1],
        content,
    )
}

/// One catalog observation plus whether discovery completed within a stable revision
/// (`upstream/dsh/packages/skill/skill/src/index.ts:249-254`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillCatalogSnapshot {
    /// Sorted invocation-neutral summaries collected in this observation.
    pub skills: Vec<SkillSummary>,
    /// Whether every registered provider completed cleanly.
    pub complete: bool,
}

/// Provider candidates plus whether the discovery is authoritative/cacheable
/// (`upstream/dsh/packages/skill/skill/src/index.ts:257-262`).
#[derive(Debug, Clone, PartialEq)]
pub struct SkillProviderObservation {
    pub candidates: Vec<SkillCandidate>,
    pub complete: bool,
}

impl SkillProviderObservation {
    /// Complete observation wrapping `candidates`.
    pub fn complete(candidates: Vec<SkillCandidate>) -> Self {
        Self {
            candidates,
            complete: true,
        }
    }

    /// Incomplete observation (will not be cached by [`SkillRegistry`]).
    pub fn incomplete(candidates: Vec<SkillCandidate>) -> Self {
        Self {
            candidates,
            complete: false,
        }
    }
}

/// Provider interface for one source of skills
/// (`upstream/dsh/packages/skill/skill/src/index.ts:265-290`).
pub trait SkillProvider: Send + Sync {
    /// Unique provider name in the registry (must not be `"runtime"`).
    fn name(&self) -> &str;

    /// List available skill candidates for `options`.
    fn list(&self, options: &SkillLookupOptions) -> Result<SkillProviderObservation, SkillError>;

    /// Load a complete skill body for a previously listed candidate, or `None` if gone.
    fn get(
        &self,
        candidate: &SkillCandidate,
        options: &SkillLookupOptions,
    ) -> Result<Option<SkillDefinition>, SkillError>;
}

#[derive(Clone)]
struct RegisteredProvider {
    provider: Arc<dyn SkillProvider>,
    order: u64,
}

#[derive(Default)]
struct SkillLayer {
    /// Providers in registration order (keyed by provider name).
    providers: Vec<(String, RegisteredProvider)>,
    /// Runtime skills registered into this layer (first-wins).
    runtime: BTreeMap<String, SkillDefinition>,
}

impl SkillLayer {
    fn has_provider(&self, name: &str) -> bool {
        self.providers.iter().any(|(n, _)| n == name)
    }

    fn get_provider(&self, name: &str) -> Option<&RegisteredProvider> {
        self.providers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, p)| p)
    }

    fn remove_provider(&mut self, name: &str) -> bool {
        if let Some(pos) = self.providers.iter().position(|(n, _)| n == name) {
            self.providers.remove(pos);
            true
        } else {
            false
        }
    }
}

#[derive(Clone)]
enum EntryOwner {
    Runtime,
    Provider(Arc<dyn SkillProvider>),
}

#[derive(Clone)]
struct IndexedCandidate {
    candidate: SkillCandidate,
    owner: EntryOwner,
    provider_order: i128,
    local_order: usize,
    layer_scope: Option<SkillScopeId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    cwd: Option<PathBuf>,
    chain: Vec<SkillScopeId>,
    revision: u64,
}

struct RegistryState {
    global: SkillLayer,
    scoped: BTreeMap<SkillScopeId, SkillLayer>,
    scope_parents: BTreeMap<SkillScopeId, Option<SkillScopeId>>,
    next_scope_id: u64,
    next_provider_order: u64,
    revision: u64,
    collect_cache_max_entries: usize,
    collect_cache_order: VecDeque<CacheKey>,
    collect_cache: Vec<(CacheKey, BTreeMap<String, IndexedCandidate>)>,
    warnings: Vec<String>,
}

impl RegistryState {
    fn new(collect_cache_max_entries: usize) -> Self {
        Self {
            global: SkillLayer::default(),
            scoped: BTreeMap::new(),
            scope_parents: BTreeMap::new(),
            next_scope_id: 1,
            next_provider_order: 0,
            revision: 0,
            collect_cache_max_entries,
            collect_cache_order: VecDeque::new(),
            collect_cache: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn invalidate(&mut self) {
        self.revision = self.revision.saturating_add(1);
        self.collect_cache_order.clear();
        self.collect_cache.clear();
    }

    fn scope_chain(&self, scope: Option<SkillScopeId>) -> Vec<SkillScopeId> {
        let mut chain = Vec::new();
        let mut current = scope;
        let mut visited = BTreeSet::new();
        while let Some(id) = current {
            if !visited.insert(id) {
                break;
            }
            chain.push(id);
            current = self.scope_parents.get(&id).copied().flatten();
        }
        // Farthest ancestor first, exact scope last (`index.ts:536-539`).
        chain.reverse();
        chain
    }

    fn layer_mut(&mut self, scope: Option<SkillScopeId>) -> &mut SkillLayer {
        match scope {
            None => &mut self.global,
            Some(id) => self.scoped.entry(id).or_default(),
        }
    }

    fn layer_ref(&self, scope: Option<SkillScopeId>) -> Option<&SkillLayer> {
        match scope {
            None => Some(&self.global),
            Some(id) => self.scoped.get(&id),
        }
    }

    fn cache_get(&self, key: &CacheKey) -> Option<BTreeMap<String, IndexedCandidate>> {
        self.collect_cache
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
    }

    fn cache_insert(&mut self, key: CacheKey, entries: BTreeMap<String, IndexedCandidate>) {
        if let Some(pos) = self.collect_cache.iter().position(|(k, _)| k == &key) {
            self.collect_cache[pos].1 = entries;
            return;
        }
        self.collect_cache.push((key.clone(), entries));
        self.collect_cache_order.push_back(key);
        while self.collect_cache.len() > self.collect_cache_max_entries {
            if let Some(oldest) = self.collect_cache_order.pop_front() {
                if let Some(pos) = self.collect_cache.iter().position(|(k, _)| k == &oldest) {
                    self.collect_cache.remove(pos);
                }
            } else {
                break;
            }
        }
    }
}

/// Layered registry of skill providers and runtime skills
/// (`upstream/dsh/packages/skill/skill/src/index.ts:356-683`).
pub struct SkillRegistry {
    state: Mutex<RegistryState>,
}

impl Default for SkillRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl SkillRegistry {
    /// Create a registry with [`DEFAULT_COLLECT_CACHE_ENTRIES`] (128).
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState::new(DEFAULT_COLLECT_CACHE_ENTRIES)),
        }
    }

    /// Create a registry with an explicit `collect_cache_max_entries >= 1`
    /// (`index.ts:375-377`).
    pub fn with_cache_capacity(collect_cache_max_entries: usize) -> Result<Self, SkillError> {
        if collect_cache_max_entries < 1 {
            return Err(SkillError::invalid_definition(
                "collectCacheMaxEntries >= 1",
                "collectCacheMaxEntries == 0",
                "harness-skill::seam::SkillRegistry::with_cache_capacity (upstream: packages/skill/skill/src/index.ts:377)",
                "pass a positive integer for collect_cache_max_entries",
            ));
        }
        Ok(Self {
            state: Mutex::new(RegistryState::new(collect_cache_max_entries)),
        })
    }

    /// Define a new scope with an optional parent scope for layered shadowing.
    pub fn create_scope(&self, parent: Option<SkillScopeId>) -> SkillScopeId {
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        let id = SkillScopeId(st.next_scope_id);
        st.next_scope_id += 1;
        st.scope_parents.insert(id, parent);
        id
    }

    /// Register a provider into the global layer (`scope = None`) or a specific scope layer
    /// (`upstream/dsh/packages/skill/skill/src/index.ts:389-423`).
    ///
    /// Rejects the reserved name `"runtime"` and duplicate provider names within the same layer.
    pub fn register_provider(
        &self,
        provider: Arc<dyn SkillProvider>,
        scope: Option<SkillScopeId>,
    ) -> Result<(), SkillError> {
        let location =
            "harness-skill::seam::SkillRegistry::register_provider (upstream: packages/skill/skill/src/index.ts:389-423)";
        let name = provider.name().to_owned();
        if name.is_empty() {
            return Err(SkillError::invalid_definition(
                "non-empty skill provider name",
                "empty provider name",
                location,
                "assign a unique non-empty provider name",
            ));
        }
        if name == RUNTIME_PROVIDER {
            return Err(SkillError::invalid_definition(
                "provider name other than reserved \"runtime\"",
                "provider name \"runtime\"",
                location,
                "use SkillRegistry::register() for runtime skills or pick a distinct provider name",
            ));
        }

        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        let order = st.next_provider_order;
        let already_registered = st.layer_ref(scope).is_some_and(|l| l.has_provider(&name));
        if already_registered {
            return Err(SkillError::invalid_definition(
                format!("unique skill provider name `{name}` within layer"),
                format!("skill provider `{name}` is already registered in this layer"),
                location,
                "unregister the existing provider before re-registering or choose a distinct name",
            ));
        }
        st.next_provider_order += 1;
        st.layer_mut(scope)
            .providers
            .push((name, RegisteredProvider { provider, order }));
        st.invalidate();
        Ok(())
    }

    /// Unregister a previously registered provider from `scope` (or global when `None`) and
    /// invalidate catalog caches.
    pub fn unregister_provider(&self, provider_name: &str, scope: Option<SkillScopeId>) -> bool {
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        let removed = st
            .layer_mut(scope)
            .remove_provider(provider_name);
        if removed {
            st.invalidate();
        }
        removed
    }

    /// Register a runtime skill into `scope` (or global when `None`)
    /// (`upstream/dsh/packages/skill/skill/src/index.ts:435-454`).
    ///
    /// First-wins within one layer: returns `Ok(true)` if inserted, `Ok(false)` (with a recorded
    /// warning) if a runtime skill with the same name already exists in that layer.
    pub fn register(
        &self,
        skill: SkillRegistration,
        scope: Option<SkillScopeId>,
    ) -> Result<bool, SkillError> {
        let location =
            "harness-skill::seam::SkillRegistry::register (upstream: packages/skill/skill/src/index.ts:435-454)";
        validate_runtime_registration(&skill, location)?;

        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        if st
            .layer_ref(scope)
            .is_some_and(|l| l.runtime.contains_key(&skill.name))
        {
            st.warnings.push(format!(
                "runtime skill \"{}\" ignored because it is already registered",
                skill.name
            ));
            return Ok(false);
        }

        let definition = SkillDefinition {
            summary: SkillSummary {
                path: skill.path,
                name: skill.name.clone(),
                description: skill.description,
                when_to_use: skill.when_to_use,
                invocation: skill.invocation.unwrap_or_default(),
                source: skill.source,
                provider: skill.provider.unwrap_or_else(|| RUNTIME_PROVIDER.to_owned()),
                resource_base: skill.resource_base,
            },
            content: skill.content,
            metadata: skill.metadata,
        };
        st.layer_mut(scope).runtime.insert(skill.name, definition);
        st.invalidate();
        Ok(true)
    }

    /// Unregister a runtime skill by name from `scope` (or global when `None`).
    pub fn unregister_runtime(&self, name: &str, scope: Option<SkillScopeId>) -> bool {
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        let removed = st.layer_mut(scope).runtime.remove(name).is_some();
        if removed {
            st.invalidate();
        }
        removed
    }

    /// Manually invalidate cached catalog observations and bump the revision counter.
    pub fn invalidate(&self) {
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        st.invalidate();
    }

    /// Current cache revision counter (incremented on every mutation or invalidation).
    pub fn revision(&self) -> u64 {
        self.state
            .lock()
            .expect("skill registry mutex poisoned")
            .revision
    }

    /// Drain recorded non-fatal warnings (duplicate ignored skills, failed providers).
    pub fn drain_warnings(&self) -> Vec<String> {
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        std::mem::take(&mut st.warnings)
    }

    /// List sorted invocation-neutral skill summaries (`index.ts:465-467`).
    pub fn list(&self, options: &SkillViewOptions) -> Result<Vec<SkillSummary>, SkillError> {
        Ok(self.snapshot(options)?.skills)
    }

    /// Observe the current invocation-neutral catalog and discovery completeness
    /// (`index.ts:476-484`).
    pub fn snapshot(
        &self,
        options: &SkillViewOptions,
    ) -> Result<SkillCatalogSnapshot, SkillError> {
        let (entries, complete) = self.collect(options)?;
        let mut skills: Vec<SkillSummary> = entries
            .into_values()
            .map(|e| e.candidate.summary)
            .collect();
        skills.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(SkillCatalogSnapshot { skills, complete })
    }

    /// Load and validate the winning skill definition for `name`, or `Ok(None)` when absent or
    /// invalid name (`upstream/dsh/packages/skill/skill/src/index.ts:494-511`).
    pub fn get(
        &self,
        name: &str,
        options: &SkillViewOptions,
    ) -> Result<Option<SkillDefinition>, SkillError> {
        if !is_skill_name(name) {
            return Ok(None);
        }
        check_lookup_aborted(&options.lookup)?;
        let (entries, _) = self.collect(options)?;
        check_lookup_aborted(&options.lookup)?;
        let Some(matched) = entries.get(name) else {
            return Ok(None);
        };

        let loaded = match &matched.owner {
            EntryOwner::Runtime => match &matched.candidate.locator {
                SkillLocator::Runtime(def) => Some((**def).clone()),
                _ => None,
            },
            EntryOwner::Provider(provider) => {
                provider.get(&matched.candidate, &options.lookup)?
            }
        };

        let Some(definition) = loaded else {
            return Ok(None);
        };
        validate_definition(&definition)?;
        if definition.summary.name != matched.candidate.summary.name {
            self.invalidate_if_live(matched);
            return Ok(None);
        }
        Ok(Some(definition))
    }

    fn invalidate_if_live(&self, entry: &IndexedCandidate) {
        let EntryOwner::Provider(ref provider) = entry.owner else {
            return;
        };
        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        let is_live = st
            .layer_ref(entry.layer_scope)
            .and_then(|l| l.get_provider(provider.name()))
            .is_some_and(|reg| Arc::ptr_eq(&reg.provider, provider));
        if is_live {
            st.invalidate();
        }
    }

    fn collect(
        &self,
        options: &SkillViewOptions,
    ) -> Result<(BTreeMap<String, IndexedCandidate>, bool), SkillError> {
        check_lookup_aborted(&options.lookup)?;
        let remote = options.lookup.host.is_some();

        let (revision, cache_key, layer_snapshots) = {
            let st = self.state.lock().expect("skill registry mutex poisoned");
            let chain = st.scope_chain(options.scope);
            let key = CacheKey {
                cwd: options.lookup.cwd.clone(),
                chain: chain.clone(),
                revision: st.revision,
            };
            if !remote {
                if let Some(cached) = st.cache_get(&key) {
                    return Ok((cached, true));
                }
            }
            let mut layers = Vec::with_capacity(1 + chain.len());
            layers.push((
                None,
                st.global.runtime.clone(),
                st.global.providers.clone(),
            ));
            for scope_id in chain {
                if let Some(layer) = st.scoped.get(&scope_id) {
                    layers.push((
                        Some(scope_id),
                        layer.runtime.clone(),
                        layer.providers.clone(),
                    ));
                }
            }
            (st.revision, key, layers)
        };

        let mut merged: BTreeMap<String, IndexedCandidate> = BTreeMap::new();
        let mut cacheable = true;
        let mut new_warnings = Vec::new();

        for (layer_scope, runtime_skills, providers) in layer_snapshots {
            check_lookup_aborted(&options.lookup)?;
            let mut layer_entries: Vec<IndexedCandidate> = Vec::new();

            for (local_order, skill) in runtime_skills.into_values().enumerate() {
                let candidate = runtime_candidate(skill);
                layer_entries.push(IndexedCandidate {
                    candidate,
                    owner: EntryOwner::Runtime,
                    provider_order: -1,
                    local_order,
                    layer_scope,
                });
            }

            for (_prov_name, reg) in providers {
                check_lookup_aborted(&options.lookup)?;
                let obs = match reg.provider.list(&options.lookup) {
                    Ok(o) => o,
                    Err(err) => {
                        if options.lookup.is_aborted() {
                            return Err(err);
                        }
                        cacheable = false;
                        new_warnings.push(format!(
                            "skill provider \"{}\" skipped: {}",
                            reg.provider.name(),
                            err.found
                        ));
                        continue;
                    }
                };
                if !obs.complete {
                    cacheable = false;
                }
                for (local_order, candidate) in obs.candidates.into_iter().enumerate() {
                    validate_candidate(&candidate, reg.provider.name())?;
                    layer_entries.push(IndexedCandidate {
                        candidate,
                        owner: EntryOwner::Provider(Arc::clone(&reg.provider)),
                        provider_order: i128::from(reg.order),
                        local_order,
                        layer_scope,
                    });
                }
            }

            // Within one layer: lower rank wins, then earlier provider registration order,
            // then earlier local candidate order (`index.ts:846-850`).
            layer_entries.sort_by(|a, b| {
                a.candidate
                    .rank
                    .cmp(&b.candidate.rank)
                    .then_with(|| a.provider_order.cmp(&b.provider_order))
                    .then_with(|| a.local_order.cmp(&b.local_order))
            });

            let mut seen_in_layer = BTreeSet::new();
            for entry in layer_entries {
                if !seen_in_layer.insert(entry.candidate.summary.name.clone()) {
                    new_warnings.push(format!(
                        "skill \"{}\" from {} ignored because a higher-priority skill already exists",
                        entry.candidate.summary.name,
                        entry.candidate.summary.source.as_str()
                    ));
                    continue;
                }
                // Nearer layer replaces global / ancestor layer outright (`index.ts:544`).
                merged.insert(entry.candidate.summary.name.clone(), entry);
            }
        }

        check_lookup_aborted(&options.lookup)?;

        let mut st = self.state.lock().expect("skill registry mutex poisoned");
        st.warnings.extend(new_warnings);
        if st.revision != revision {
            return Ok((merged, false));
        }
        if cacheable && !remote {
            st.cache_insert(cache_key, merged.clone());
        }
        Ok((merged, cacheable))
    }
}

fn check_lookup_aborted(lookup: &SkillLookupOptions) -> Result<(), SkillError> {
    if lookup.is_aborted() {
        return Err(SkillError::read_failed(
            "active non-aborted skill lookup",
            "skill lookup aborted by caller signal",
            "harness-skill::seam::check_lookup_aborted (upstream: packages/skill/skill/src/index.ts:878-880)",
            "retry with a fresh non-aborted lookup",
        ));
    }
    Ok(())
}

fn runtime_candidate(skill: SkillDefinition) -> SkillCandidate {
    SkillCandidate {
        summary: skill.summary.clone(),
        rank: RUNTIME_RANK,
        metadata: skill.metadata.clone(),
        locator: SkillLocator::Runtime(Box::new(skill)),
    }
}

fn validate_runtime_registration(
    skill: &SkillRegistration,
    location: &'static str,
) -> Result<(), SkillError> {
    if !is_skill_name(&skill.name) {
        return Err(SkillError::invalid_definition(
            "valid kebab-case skill name matching ^[a-z0-9]+(?:-[a-z0-9]+)*$",
            format!("invalid skill name \"{}\"", skill.name),
            location,
            "use lowercase ASCII letters, digits, and single interior hyphens",
        ));
    }
    if skill.description.is_empty() {
        return Err(SkillError::invalid_definition(
            "non-empty skill description",
            format!("skill \"{}\" has empty description", skill.name),
            location,
            "provide a non-empty description string",
        ));
    }
    Ok(())
}

fn validate_candidate(candidate: &SkillCandidate, provider_name: &str) -> Result<(), SkillError> {
    let location =
        "harness-skill::seam::validate_candidate (upstream: packages/skill/skill/src/index.ts:728-763)";
    if !is_skill_name(&candidate.summary.name) {
        return Err(SkillError::invalid_definition(
            "valid kebab-case skill name",
            format!(
                "provider \"{provider_name}\" returned invalid skill name \"{}\"",
                candidate.summary.name
            ),
            location,
            "ensure provider only emits valid kebab-case skill names",
        ));
    }
    if candidate.summary.description.is_empty() {
        return Err(SkillError::invalid_definition(
            "non-empty skill description",
            format!(
                "provider \"{provider_name}\" returned skill \"{}\" without a description",
                candidate.summary.name
            ),
            location,
            "require a non-empty description before emitting candidates",
        ));
    }
    if candidate.summary.provider != provider_name {
        return Err(SkillError::invalid_definition(
            format!("candidate.provider == \"{provider_name}\""),
            format!(
                "provider \"{provider_name}\" returned skill \"{}\" for provider \"{}\"",
                candidate.summary.name, candidate.summary.provider
            ),
            location,
            "set candidate.summary.provider to the owning provider's name",
        ));
    }
    Ok(())
}

fn validate_definition(definition: &SkillDefinition) -> Result<(), SkillError> {
    let location =
        "harness-skill::seam::validate_definition (upstream: packages/skill/skill/src/index.ts:773-801)";
    if !is_skill_name(&definition.summary.name) {
        return Err(SkillError::invalid_definition(
            "valid kebab-case skill name",
            format!("loaded skill has invalid name \"{}\"", definition.summary.name),
            location,
            "ensure loaded skill frontmatter declares a valid kebab-case name",
        ));
    }
    if definition.summary.description.is_empty() {
        return Err(SkillError::invalid_definition(
            "non-empty skill description",
            format!("loaded skill \"{}\" requires a description", definition.summary.name),
            location,
            "ensure loaded skill declares a non-empty description",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    struct StaticProvider {
        name: String,
        candidates: Vec<(SkillCandidate, String)>,
        list_calls: AtomicUsize,
        fail_list: bool,
        incomplete: bool,
    }

    impl StaticProvider {
        fn new(name: &str, items: Vec<(SkillCandidate, String)>) -> Self {
            Self {
                name: name.to_owned(),
                candidates: items,
                list_calls: AtomicUsize::new(0),
                fail_list: false,
                incomplete: false,
            }
        }
    }

    impl SkillProvider for StaticProvider {
        fn name(&self) -> &str {
            &self.name
        }

        fn list(
            &self,
            _options: &SkillLookupOptions,
        ) -> Result<SkillProviderObservation, SkillError> {
            self.list_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_list {
                return Err(SkillError::read_failed(
                    "readable provider",
                    "simulated provider list failure",
                    "test",
                    "retry",
                ));
            }
            let cands = self.candidates.iter().map(|(c, _)| c.clone()).collect();
            Ok(SkillProviderObservation {
                candidates: cands,
                complete: !self.incomplete,
            })
        }

        fn get(
            &self,
            candidate: &SkillCandidate,
            _options: &SkillLookupOptions,
        ) -> Result<Option<SkillDefinition>, SkillError> {
            Ok(self
                .candidates
                .iter()
                .find(|(c, _)| c.summary.name == candidate.summary.name)
                .map(|(c, body)| SkillDefinition {
                    summary: c.summary.clone(),
                    content: body.clone(),
                    metadata: c.metadata.clone(),
                }))
        }
    }

    fn mk_candidate(
        name: &str,
        desc: &str,
        provider: &str,
        source: SkillSource,
        rank: i32,
        invocation: SkillInvocationPolicy,
    ) -> SkillCandidate {
        SkillCandidate {
            summary: SkillSummary {
                path: None,
                name: name.to_owned(),
                description: desc.to_owned(),
                when_to_use: None,
                invocation,
                source,
                provider: provider.to_owned(),
                resource_base: None,
            },
            rank,
            locator: SkillLocator::Opaque(SettingValue::String(name.to_owned())),
            metadata: None,
        }
    }

    #[test]
    fn is_skill_name_matches_upstream_regex() {
        assert!(is_skill_name("a"));
        assert!(is_skill_name("0"));
        assert!(is_skill_name("my-skill-123"));
        assert!(!is_skill_name(""));
        assert!(!is_skill_name("-leading"));
        assert!(!is_skill_name("trailing-"));
        assert!(!is_skill_name("double--hyphen"));
        assert!(!is_skill_name("UpperCase"));
        assert!(!is_skill_name("under_score"));
        assert!(!is_skill_name("slash/name"));
    }

    #[test]
    fn render_skill_content_matches_upstream_xml_and_escaping() {
        let rendered = render_skill_content(
            "deploy",
            "filesystem",
            Some(&SkillResourceBase::Directory {
                path: "/tmp/<a&b>".to_owned(),
                host: Some("remote-1".to_owned()),
            }),
            "Run <step> & verify",
        );
        assert!(rendered.starts_with("<skill_content name=\"deploy\">\n<skill_resources>\n"));
        assert!(rendered.contains(
            "Base directory for this skill: /tmp/&lt;a&amp;b&gt; on host \"remote-1\""
        ));
        assert!(rendered.contains("<skill_instructions>\nRun <step> & verify\n</skill_instructions>"));
        assert!(rendered.ends_with("</skill_content>"));
    }

    #[test]
    fn registry_enforces_reserved_and_duplicate_providers_and_rank_precedence() {
        let reg = SkillRegistry::new();

        // Reserved provider name "runtime" rejected
        let runtime_prov = Arc::new(StaticProvider::new("runtime", vec![]));
        let err = reg.register_provider(runtime_prov, None).unwrap_err();
        assert_eq!(err.as_str(), "SKILL_INVALID_DEFINITION");

        // Duplicate provider in same layer rejected
        let p1 = Arc::new(StaticProvider::new(
            "p1",
            vec![
                (
                    mk_candidate(
                        "shared",
                        "from user rank 400",
                        "p1",
                        SkillSource::UserDsh,
                        400,
                        SkillInvocationPolicy::default(),
                    ),
                    "user body".to_owned(),
                ),
                (
                    mk_candidate(
                        "shared",
                        "from project rank 100",
                        "p1",
                        SkillSource::ProjectDsh,
                        100,
                        SkillInvocationPolicy::default(),
                    ),
                    "project body".to_owned(),
                ),
            ],
        ));
        let p1_dyn: Arc<dyn SkillProvider> = p1.clone();
        reg.register_provider(Arc::clone(&p1_dyn), None).unwrap();
        let dup_err = reg.register_provider(p1_dyn, None).unwrap_err();
        assert_eq!(dup_err.as_str(), "SKILL_INVALID_DEFINITION");

        // Runtime skill (rank 250) loses to project (rank 100) for "shared", wins for "only-rt"
        assert!(reg
            .register(
                SkillRegistration {
                    path: None,
                    name: "shared".to_owned(),
                    description: "from runtime rank 250".to_owned(),
                    when_to_use: None,
                    invocation: None,
                    source: SkillSource::Runtime,
                    provider: None,
                    resource_base: None,
                    content: "runtime body".to_owned(),
                    metadata: None,
                },
                None
            )
            .unwrap());
        // Duplicate runtime registration in same layer is first-wins (ignored -> Ok(false))
        assert!(!reg
            .register(
                SkillRegistration {
                    path: None,
                    name: "shared".to_owned(),
                    description: "second runtime ignored".to_owned(),
                    when_to_use: None,
                    invocation: None,
                    source: SkillSource::Runtime,
                    provider: None,
                    resource_base: None,
                    content: "ignored".to_owned(),
                    metadata: None,
                },
                None
            )
            .unwrap());

        let view = SkillViewOptions::default();
        let snap = reg.snapshot(&view).unwrap();
        assert!(snap.complete);
        assert_eq!(snap.skills.len(), 1);
        assert_eq!(snap.skills[0].name, "shared");
        assert_eq!(snap.skills[0].description, "from project rank 100");
        assert_eq!(p1.list_calls.load(Ordering::Relaxed), 1);

        // Second lookup hits collect cache
        let _ = reg.list(&view).unwrap();
        assert_eq!(p1.list_calls.load(Ordering::Relaxed), 1);

        // Scoped layer shadows global layer outright even with worse rank (600 > 100)
        let scope = reg.create_scope(None);
        let p_scoped = Arc::new(StaticProvider::new(
            "p1",
            vec![(
                mk_candidate(
                    "shared",
                    "from scoped layer rank 600",
                    "p1",
                    SkillSource::Bundled,
                    600,
                    SkillInvocationPolicy::default(),
                ),
                "scoped body".to_owned(),
            )],
        ));
        reg.register_provider(p_scoped, Some(scope)).unwrap();

        let scoped_view = SkillViewOptions {
            lookup: SkillLookupOptions::default(),
            scope: Some(scope),
        };
        let scoped_def = reg.get("shared", &scoped_view).unwrap().unwrap();
        assert_eq!(scoped_def.summary.description, "from scoped layer rank 600");
        assert_eq!(scoped_def.content, "scoped body");

        // Invalid skill name returns None cleanly
        assert!(reg.get("Not_Valid", &view).unwrap().is_none());
    }

    #[test]
    fn failed_or_incomplete_provider_marks_snapshot_incomplete_and_bypasses_cache() {
        let reg = SkillRegistry::new();
        let mut failing = StaticProvider::new("broken", vec![]);
        failing.fail_list = true;
        let failing = Arc::new(failing);
        let failing_dyn: Arc<dyn SkillProvider> = failing.clone();
        reg.register_provider(failing_dyn, None).unwrap();

        let view = SkillViewOptions::default();
        let snap1 = reg.snapshot(&view).unwrap();
        assert!(!snap1.complete);
        let snap2 = reg.snapshot(&view).unwrap();
        assert!(!snap2.complete);
        // Must have retried because incomplete observations are never cached
        assert_eq!(failing.list_calls.load(Ordering::Relaxed), 2);
    }
}
