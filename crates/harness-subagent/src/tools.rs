//! Pure-`std` `tool-subagent` and `tool-subagent-control` argument validation, model/preset
//! selection policy, result rendering, and `harness-core` [`ToolDefinition`] factories.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/tool-subagent/src/index.ts:1-387` (`Config`,
//!     `providerWording`, delegation tool parameters, output rendering `"started subagent <name>"`,
//!     depth guidance)
//!   - `upstream/dsh/packages/subagent/tool-subagent/src/model-selection.ts:1-218`
//!     (`AllowedModelRoute`, `ModelSelectionPolicy`, `assertAllowedModelRoutes`,
//!     `delegationModelRequest`, `requestedAgentOptions`, `assertAllowedModelSelection`,
//!     `hasConfiguredLlmSelection`)
//!   - `upstream/dsh/packages/subagent/tool-subagent/src/preset-selection.ts:1-77`
//!     (`PresetSelectionConfig`, `SubagentPresetSelection`)
//!   - `upstream/dsh/packages/subagent/tool-subagent/src/list-models.ts:1-131`
//!     (`listSubagentModels` formatting & validation)
//!   - `upstream/dsh/packages/subagent/tool-subagent-control/src/index.ts:1-161`
//!     (`send_message`, `interrupt_agent`, `subagent:identity` context)
//!   - `upstream/dsh/packages/subagent/tool-subagent-control/src/list-agents.ts:1-113`
//!     (`ListAgentsStatus`, `ListAgentsEntry`, `project`, `list_agents` rendering)
//!   - `upstream/dsh/packages/subagent/tool-subagent-control/src/wait-agent.ts:1-119`
//!     (`DEFAULT_WAIT_TIMEOUT_MS`, `MIN_WAIT_TIMEOUT_MS`, `MAX_WAIT_TIMEOUT_MS`,
//!     `ReportedInput` per-call deduplication, `wait_agent` rendering)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps`
//!     defaults to `[]` for pure in-memory subagent registry/control tools; hosts wiring
//!     out-of-process or network providers may attach minimal caps via
//!     `ToolDefinition::with_declared_caps(...)` so `CapabilityGate` enforces explicit approval)
//!   - `AGENTS.md` §4 Invariant #3 (zero ambient FS/Net/Process/Clock I/O inside tool pure logic)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_types::{MessageId, SessionId, ToolCallId};

use crate::catalog::{SubagentDescendantListEntry, SubagentListEntry};
use crate::depth::{resolve_max_depth, MaxDepthPolicy};
use crate::error::{SubagentError, SubagentErrorCode};
use crate::manager::SubagentRuntime;
use crate::names::ROOT_AGENT_NAME;
use crate::types::{
    AgentModelSelection, SubagentActivationSpec, SubagentAgentOptions, SubagentDeliveryPolicy,
    SubagentInterruptAuthority, SubagentMemberNames, SubagentProvider,
};

/// Default `wait_agent` timeout in milliseconds (`wait-agent.ts:108`).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 30_000;
/// Minimum `wait_agent` timeout in milliseconds (`wait-agent.ts:109`).
pub const MIN_WAIT_TIMEOUT_MS: u64 = 10_000;
/// Maximum `wait_agent` timeout in milliseconds (`wait-agent.ts:109`).
pub const MAX_WAIT_TIMEOUT_MS: u64 = 3_600_000;

const ROUTE_DISCOVERY_HINT: &str =
    " Call `list_subagent_models`, if available, to see the routes you may select.";

// ---------------------------------------------------------------------------
// Preset selection (`tool-subagent/src/preset-selection.ts`)
// ---------------------------------------------------------------------------

/// Optional default and model-selectable preset ids (`preset-selection.ts:6-11`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PresetSelectionConfig {
    pub agent_preset: Option<String>,
    pub allowed_agent_presets: Option<Vec<String>>,
}

/// Validates configured preset choices and resolves model input against allowlist
/// (`preset-selection.ts:19-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentPresetSelection {
    config: PresetSelectionConfig,
}

impl SubagentPresetSelection {
    pub fn new(config: PresetSelectionConfig) -> Result<Self, SubagentError> {
        let location =
            "harness-subagent::tools::SubagentPresetSelection::new (upstream: packages/subagent/tool-subagent/src/preset-selection.ts:20-29)";
        if let Some(ref allowed) = config.allowed_agent_presets {
            if allowed.is_empty() {
                return Err(SubagentError::new(
                    SubagentErrorCode::PresetNotAllowed,
                    "non-empty allowedAgentPresets list",
                    "allowedAgentPresets is empty",
                    location,
                    "provide at least one allowed preset id or omit allowedAgentPresets",
                ));
            }
            let mut seen = BTreeSet::new();
            for p in allowed {
                if p.is_empty() || !seen.insert(p.as_str()) {
                    return Err(SubagentError::new(
                        SubagentErrorCode::PresetNotAllowed,
                        "unique non-empty preset ids in allowedAgentPresets",
                        format!("invalid or duplicate preset id \"{p}\""),
                        location,
                        "deduplicate allowedAgentPresets and remove empty strings",
                    ));
                }
            }
            if let Some(ref default_preset) = config.agent_preset {
                if !seen.contains(default_preset.as_str()) {
                    return Err(SubagentError::new(
                        SubagentErrorCode::PresetNotAllowed,
                        "agentPreset included in allowedAgentPresets",
                        format!("default agentPreset \"{default_preset}\" is not in allowedAgentPresets"),
                        location,
                        "add agentPreset to allowedAgentPresets or remove it",
                    ));
                }
            }
        }
        Ok(Self { config })
    }

    pub fn is_configured(&self) -> bool {
        self.config.agent_preset.is_some() || self.config.allowed_agent_presets.is_some()
    }

    pub fn choices(&self) -> Option<&[String]> {
        self.config.allowed_agent_presets.as_deref()
    }

    pub fn description(&self) -> String {
        match &self.config.agent_preset {
            None => "Agent preset for this child. Omit to inherit the parent agent's current preset.".to_owned(),
            Some(p) => format!("Agent preset for this child. Omit to use {p}."),
        }
    }

    /// Reject independent preset selection for providers lacking support or inheriting context
    /// (`preset-selection.ts:53-57`).
    pub fn assert_provider(&self, provider: &dyn SubagentProvider) -> Result<(), SubagentError> {
        if self.is_configured()
            && (!provider.capabilities().agent_preset || provider.inherits_parent_context())
        {
            return Err(SubagentError::new(
                SubagentErrorCode::UnsupportedCapability,
                "provider supporting independent agentPreset",
                format!(
                    "tool-subagent: provider \"{}\" does not support independent agent preset selection",
                    provider.name()
                ),
                "harness-subagent::tools::SubagentPresetSelection::assert_provider (upstream: packages/subagent/tool-subagent/src/preset-selection.ts:53-57)",
                "disable preset selection or bind a provider with agentPreset=true and inheritsParentContext=false",
            ));
        }
        Ok(())
    }

    /// Validate model input and apply deployment default (`preset-selection.ts:67-76`).
    pub fn resolve(&self, requested: Option<&str>) -> Result<Option<String>, SubagentError> {
        let location =
            "harness-subagent::tools::SubagentPresetSelection::resolve (upstream: packages/subagent/tool-subagent/src/preset-selection.ts:67-76)";
        let Some(id) = requested else {
            return Ok(self.config.agent_preset.clone());
        };
        let Some(choices) = self.choices() else {
            return Err(SubagentError::new(
                SubagentErrorCode::PresetSelectionDisabled,
                "omitted agent_preset (selection disabled)",
                "agent_preset selection is disabled for this tool instance",
                location,
                "omit `agent_preset` when calling this tool",
            ));
        };
        if !choices.iter().any(|c| c == id) {
            return Err(SubagentError::new(
                SubagentErrorCode::PresetNotAllowed,
                format!("agent_preset in [{}]", choices.join(", ")),
                format!("agent_preset \"{id}\" is outside allowlist"),
                location,
                format!("choose one of: {}", choices.join(", ")),
            ));
        }
        Ok(Some(id.to_owned()))
    }
}

// ---------------------------------------------------------------------------
// Model selection (`tool-subagent/src/model-selection.ts` & `list-models.ts`)
// ---------------------------------------------------------------------------

/// One exact child LLM route authorized by host settings (`model-selection.ts:12-17`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowedModelRoute {
    pub provider: String,
    pub model: String,
}

/// Exact routes currently authorized for explicit selection (`model-selection.ts:26-29`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelSelectionPolicy {
    pub routes: Vec<AllowedModelRoute>,
}

/// Validate that configured model routes are non-empty and deduplicated (`model-selection.ts:46-66`).
pub fn assert_allowed_model_routes(routes: &[AllowedModelRoute]) -> Result<(), SubagentError> {
    let location =
        "harness-subagent::tools::assert_allowed_model_routes (upstream: packages/subagent/tool-subagent/src/model-selection.ts:46-66)";
    let mut seen = BTreeSet::new();
    for route in routes {
        if route.provider.is_empty() || route.model.is_empty() {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidModelSelectionSettings,
                "non-empty provider and model ids",
                "subagent model selection contains empty provider or model id",
                location,
                "specify both non-empty provider and model for each allowed route",
            ));
        }
        let key = format!("{}\0{}", route.provider, route.model);
        if !seen.insert(key) {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidModelSelectionSettings,
                "unique provider/model routes",
                format!(
                    "subagent model selection repeats route \"{}/{}\"",
                    route.provider, route.model
                ),
                location,
                "remove duplicate route entries from model selection settings",
            ));
        }
    }
    Ok(())
}

/// Model-facing child LLM route fields (`model-selection.ts:69-73`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DelegationModelRequest {
    pub provider: Option<String>,
    pub model: Option<String>,
    pub reasoning_effort: Option<String>,
}

/// Normalize optional model-facing route fields, treating `""` as omitted (`model-selection.ts:89-95`).
pub fn delegation_model_request(
    provider: Option<&str>,
    model: Option<&str>,
    reasoning_effort: Option<&str>,
) -> DelegationModelRequest {
    DelegationModelRequest {
        provider: provider.filter(|s| !s.is_empty()).map(str::to_owned),
        model: model.filter(|s| !s.is_empty()).map(str::to_owned),
        reasoning_effort: reasoning_effort.filter(|s| !s.is_empty()).map(str::to_owned),
    }
}

pub fn has_delegation_model_request(req: &DelegationModelRequest) -> bool {
    req.provider.is_some() || req.model.is_some() || req.reasoning_effort.is_some()
}

pub fn has_configured_llm_selection(options: Option<&SubagentAgentOptions>) -> bool {
    options.is_some_and(|o| {
        o.provider.is_some() || o.model.is_some() || o.reasoning_effort.is_some()
    })
}

/// Validate explicit child model selection against host policy and merge over configured defaults
/// (`model-selection.ts:126-149`).
pub fn requested_agent_options(
    configured: Option<&SubagentAgentOptions>,
    request: &DelegationModelRequest,
    enabled: bool,
    policy: Option<&ModelSelectionPolicy>,
    parent_selection: Option<&AgentModelSelection>,
) -> Result<Option<SubagentAgentOptions>, SubagentError> {
    let location =
        "harness-subagent::tools::requested_agent_options (upstream: packages/subagent/tool-subagent/src/model-selection.ts:126-149)";
    if !has_delegation_model_request(request) {
        return Ok(configured.cloned());
    }
    if !enabled {
        return Err(SubagentError::new(
            SubagentErrorCode::ModelSelectionDisabled,
            "omitted model selection fields (disabled on tool instance)",
            "child model selection is disabled for this tool instance",
            location,
            "omit provider, model, and reasoning_effort",
        ));
    }
    let (Some(provider), Some(model)) = (&request.provider, &request.model) else {
        let msg = if request.reasoning_effort.is_none() {
            format!("child LLM `provider` and `model` must be supplied together.{ROUTE_DISCOVERY_HINT}")
        } else {
            format!("child LLM `reasoning_effort` requires both `provider` and `model`; supply both or omit all three fields.{ROUTE_DISCOVERY_HINT}")
        };
        return Err(SubagentError::new(
            SubagentErrorCode::ModelUnavailable,
            "both `provider` and `model` supplied together",
            msg,
            location,
            "supply both provider and model or omit all route fields",
        ));
    };

    assert_allowed_model_selection(
        policy,
        parent_selection,
        &AllowedModelRoute {
            provider: provider.clone(),
            model: model.clone(),
        },
    )?;

    let mut merged = configured.cloned().unwrap_or_default();
    merged.provider = Some(provider.clone());
    merged.model = Some(model.clone());
    // Explicit selection clears inherited/configured effort when omitted (`model-selection.ts:146`).
    merged.reasoning_effort = request.reasoning_effort.clone();
    Ok(Some(merged))
}

/// Enforce host authorization for an explicitly selected child route (`model-selection.ts:159-174`).
pub fn assert_allowed_model_selection(
    policy: Option<&ModelSelectionPolicy>,
    parent_selection: Option<&AgentModelSelection>,
    route: &AllowedModelRoute,
) -> Result<(), SubagentError> {
    let allowed = match policy {
        None => parent_selection
            .is_some_and(|p| p.provider == route.provider && p.model == route.model),
        Some(p) => p
            .routes
            .iter()
            .any(|r| r.provider == route.provider && r.model == route.model),
    };
    if allowed {
        return Ok(());
    }
    let suffix = if policy.is_none() {
        "; while subagent model selection is disabled, explicit selection is limited to the parent route"
    } else {
        ""
    };
    Err(SubagentError::new(
        SubagentErrorCode::ModelRouteNotAllowed,
        "authorized child LLM provider/model route",
        format!(
            "child LLM route \"{}/{}\" is not allowed by the current subagent model selection setting{suffix}.{ROUTE_DISCOVERY_HINT}",
            route.provider, route.model
        ),
        "harness-subagent::tools::assert_allowed_model_selection (upstream: packages/subagent/tool-subagent/src/model-selection.ts:159-174)",
        "select an authorized provider/model route from list_subagent_models",
    ))
}

/// Metadata for pure `list_subagent_models` rendering (`list-models.ts:31-99`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelEffortInfo {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelCatalogEntry {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub default_effort: Option<String>,
    pub efforts: Vec<ModelEffortInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmProviderCatalogEntry {
    pub id: String,
    pub name: String,
    pub models: Vec<ModelCatalogEntry>,
}

/// Pure `list_subagent_models` rendering (`tool-subagent/src/list-models.ts:39-99`).
pub fn render_list_subagent_models(
    catalog: &[LlmProviderCatalogEntry],
    policy: &ModelSelectionPolicy,
    requested_provider: Option<&str>,
    requested_model: Option<&str>,
) -> Result<String, SubagentError> {
    let location =
        "harness-subagent::tools::render_list_subagent_models (upstream: packages/subagent/tool-subagent/src/list-models.ts:39-99)";
    let req_provider = requested_provider.filter(|s| !s.is_empty());
    let req_model = requested_model.filter(|s| !s.is_empty());

    if req_model.is_some() && req_provider.is_none() {
        return Err(SubagentError::new(
            SubagentErrorCode::ModelUnavailable,
            "`provider` supplied alongside `model`",
            "`model` requires `provider`",
            location,
            "pass `provider` together with `model`",
        ));
    }

    let Some(provider_id) = req_provider else {
        let providers: Vec<String> = catalog
            .iter()
            .filter(|p| policy.routes.iter().any(|r| r.provider == p.id))
            .map(|p| format!("{} — {}", p.id, p.name))
            .collect();
        return Ok(if providers.is_empty() {
            "(no LLM providers)".to_owned()
        } else {
            providers.join("\n")
        });
    };

    let allowed_routes: Vec<&AllowedModelRoute> = policy
        .routes
        .iter()
        .filter(|r| r.provider == provider_id)
        .collect();
    if allowed_routes.is_empty() {
        return Err(SubagentError::new(
            SubagentErrorCode::ModelRouteNotAllowed,
            "authorized LLM provider id",
            format!("LLM provider \"{provider_id}\" is not allowed by the current subagent model selection setting"),
            location,
            "call list_subagent_models with no arguments to see authorized providers",
        ));
    }

    let provider = catalog.iter().find(|p| p.id == provider_id).ok_or_else(|| {
        let available: Vec<&str> = catalog
            .iter()
            .filter(|c| policy.routes.iter().any(|r| r.provider == c.id))
            .map(|c| c.id.as_str())
            .collect();
        let avail_str = if available.is_empty() {
            "(none)".to_owned()
        } else {
            available.join(", ")
        };
        SubagentError::new(
            SubagentErrorCode::LlmProviderNotFound,
            format!("registered LLM provider \"{provider_id}\""),
            format!("LLM provider \"{provider_id}\" is not registered; available providers: {avail_str}"),
            location,
            "select one of the registered providers",
        )
    })?;

    let format_model_line = |p_id: &str, m: &ModelCatalogEntry| match &m.description {
        Some(d) => format!("{p_id}/{} — {}: {d}", m.id, m.name),
        None => format!("{p_id}/{} — {}", m.id, m.name),
    };

    let Some(model_id) = req_model else {
        let lines: Vec<String> = provider
            .models
            .iter()
            .filter(|m| allowed_routes.iter().any(|r| r.model == m.id))
            .map(|m| format_model_line(&provider.id, m))
            .collect();
        return Ok(if lines.is_empty() {
            format!("(no advertised models for {})", provider.id)
        } else {
            lines.join("\n")
        });
    };

    if !allowed_routes.iter().any(|r| r.model == model_id) {
        return Err(SubagentError::new(
            SubagentErrorCode::ModelRouteNotAllowed,
            "authorized model id for provider",
            format!(
                "child LLM route \"{}/{model_id}\" is not allowed by the current subagent model selection setting",
                provider.id
            ),
            location,
            "call list_subagent_models with only `provider` to see authorized models",
        ));
    }

    let model = provider
        .models
        .iter()
        .find(|m| m.id == model_id)
        .ok_or_else(|| {
            SubagentError::new(
                SubagentErrorCode::ModelUnavailable,
                format!("advertised model \"{model_id}\" under \"{}\"", provider.id),
                format!("model \"{}/{model_id}\" not found in catalog", provider.id),
                location,
                "choose an advertised model id",
            )
        })?;

    let efforts = if model.efforts.is_empty() {
        "(no advertised reasoning efforts)".to_owned()
    } else {
        model
            .efforts
            .iter()
            .map(|e| {
                let def = if model.default_effort.as_deref() == Some(e.id.as_str()) {
                    " (default)"
                } else {
                    ""
                };
                match &e.description {
                    Some(d) => format!("{}{def} — {}: {d}", e.id, e.name),
                    None => format!("{}{def} — {}", e.id, e.name),
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok(format!(
        "{}\nReasoning efforts:\n{efforts}",
        format_model_line(&provider.id, model)
    ))
}

// ---------------------------------------------------------------------------
// tool-subagent pure logic (`tool-subagent/src/index.ts`)
// ---------------------------------------------------------------------------

/// Context-sensitive delegation wording (`tool-subagent/src/index.ts:115-136`).
pub fn provider_wording(inherits_conversation: bool) -> (&'static str, &'static str) {
    if inherits_conversation {
        (
            "Delegate a task to a subagent that inherits this conversation through the last completed step, including earlier tool results in this turn. Use it for follow-up analysis, review, or other work that needs this context.",
            "The task for the subagent. Include any new instructions or context from the current step that it needs.",
        )
    } else {
        (
            "Delegate a self-contained task to a subagent (a separate agent that works in its own context) to offload focused, independent work — research, a scoped implementation, an analysis — so it does not consume this conversation's context. The subagent returns its result, not its intermediate steps.",
            "The complete, self-contained task for the subagent. It does not share this conversation's context, so include everything it needs.",
        )
    }
}

/// Configuration for one `tool-subagent` instance (`tool-subagent/src/index.ts:46-83`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSubagentConfig {
    pub provider: String,
    pub tool_name: String,
    pub model_selection: bool,
    pub model_discovery: bool,
    pub agent_options: Option<SubagentAgentOptions>,
    pub preset_config: PresetSelectionConfig,
    pub max_depth: MaxDepthPolicy,
}

impl ToolSubagentConfig {
    pub fn new(provider: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            tool_name: "subagent".to_owned(),
            model_selection: false,
            model_discovery: false,
            agent_options: None,
            preset_config: PresetSelectionConfig::default(),
            max_depth: MaxDepthPolicy::HostDefault,
        }
    }

    /// Reject removed legacy config keys (`tool-subagent/src/index.ts:145-149`).
    pub fn reject_legacy_keys(keys: &[&str]) -> Result<(), SubagentError> {
        for &field in keys {
            if field == "persona" || field == "toolFilter" {
                return Err(SubagentError::new(
                    SubagentErrorCode::UnsupportedCapability,
                    "agentPreset configuration",
                    format!("tool-subagent: {field} is no longer supported; configure persona and tool plugins in an Agent Preset and select it with agentPreset"),
                    "harness-subagent::tools::ToolSubagentConfig::reject_legacy_keys (upstream: packages/subagent/tool-subagent/src/index.ts:145-149)",
                    "migrate legacy persona/toolFilter to agentPreset",
                ));
            }
        }
        Ok(())
    }

    /// Validate config against a concrete provider (`tool-subagent/src/index.ts:161-180`).
    pub fn validate_against_provider(
        &self,
        provider: &dyn SubagentProvider,
        host_default_max_depth: u64,
    ) -> Result<(), SubagentError> {
        let location =
            "harness-subagent::tools::ToolSubagentConfig::validate_against_provider (upstream: packages/subagent/tool-subagent/src/index.ts:161-180)";
        let presets = SubagentPresetSelection::new(self.preset_config.clone())?;
        presets.assert_provider(provider)?;
        if resolve_max_depth(self.max_depth, host_default_max_depth).is_some()
            && !provider.capabilities().depth_limit
        {
            return Err(SubagentError::new(
                SubagentErrorCode::UnsupportedCapability,
                "provider with depthLimit capability or maxDepth: ProviderManaged",
                format!(
                    "tool-subagent: provider \"{}\" cannot enforce maxDepth (no depthLimit capability)",
                    provider.name()
                ),
                location,
                "set max_depth to MaxDepthPolicy::ProviderManaged",
            ));
        }
        if self.agent_options.is_some() && !provider.capabilities().agent_options {
            return Err(SubagentError::new(
                SubagentErrorCode::UnsupportedCapability,
                "provider with agentOptions capability",
                format!(
                    "tool-subagent: provider \"{}\" does not support child agentOptions",
                    provider.name()
                ),
                location,
                "omit agent_options or choose a provider with agentOptions support",
            ));
        }
        if self.model_selection && !provider.capabilities().agent_options {
            return Err(SubagentError::new(
                SubagentErrorCode::UnsupportedCapability,
                "provider with agentOptions capability for modelSelection",
                format!(
                    "tool-subagent: provider \"{}\" does not support child model selection",
                    provider.name()
                ),
                location,
                "disable model_selection or choose a provider with agentOptions support",
            ));
        }
        Ok(())
    }
}

/// Validated `subagent` tool arguments (`tool-subagent/src/index.ts:226-267`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubagentToolArgs {
    pub description: String,
    pub prompt: String,
    pub name: Option<String>,
    pub agent_preset: Option<String>,
    pub model_request: DelegationModelRequest,
}

/// Parse `subagent` tool arguments from [`ToolInput::Map`].
pub fn parse_subagent_args(input: &ToolInput) -> Result<SubagentToolArgs, ToolFailure> {
    let map = input.as_map().ok_or_else(|| {
        ToolFailure::with_info(
            "subagent tool expects structured key-value map arguments",
            ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
        )
    })?;
    let description = map
        .get("description")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ToolFailure::with_info(
                "`description` must be a non-empty string",
                ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
            )
        })?
        .to_owned();
    let prompt = map
        .get("prompt")
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            ToolFailure::with_info(
                "`prompt` must be a non-empty string",
                ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
            )
        })?
        .to_owned();
    let name = map
        .get("name")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let agent_preset = map
        .get("agent_preset")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let model_request = delegation_model_request(
        map.get("provider").map(String::as_str),
        map.get("model").map(String::as_str),
        map.get("reasoning_effort").map(String::as_str),
    );
    Ok(SubagentToolArgs {
        description,
        prompt,
        name,
        agent_preset,
        model_request,
    })
}

/// Render `subagent` tool activation output (`tool-subagent/src/index.ts:278`).
pub fn render_subagent_start_output(name: &str) -> String {
    format!("started subagent {name}")
}

/// Render depth-ceiling warning context (`tool-subagent/src/index.ts:375-384`).
pub fn render_depth_limit_context(tool_name: &str, depth: u64, max_depth: u64) -> String {
    if depth < max_depth {
        return String::new();
    }
    format!(
        "Delegation depth for `{tool_name}`: current {depth}, maximum {max_depth}, remaining levels 0. Do not call `{tool_name}` at this depth; carry out the work directly."
    )
}

// ---------------------------------------------------------------------------
// tool-subagent-control pure logic (`list-agents.ts`, `wait-agent.ts`, `index.ts`)
// ---------------------------------------------------------------------------

/// Model-facing status of one `list_agents` row (`list-agents.ts:13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ListAgentsStatus {
    Running,
    Inactive,
    Corrupt,
    Unsupported,
    Unavailable,
}

impl ListAgentsStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Inactive => "inactive",
            Self::Corrupt => "corrupt",
            Self::Unsupported => "unsupported",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One model-facing tree member row (`list-agents.ts:16-20`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAgentsEntry {
    pub name: String,
    pub status: ListAgentsStatus,
    pub description: Option<String>,
}

/// Output payload of `list_agents` (`list-agents.ts:68-87`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListAgentsOutput {
    pub running: usize,
    pub limit: usize,
    pub agents: Vec<ListAgentsEntry>,
}

/// Project one descendant catalog row into a model-facing [`ListAgentsEntry`], omitting
/// non-continuable (`one-shot` / `external`) children (`list-agents.ts:28-38`).
pub fn project_list_agents_entry<F>(
    row: &SubagentDescendantListEntry,
    mut is_agent_running: F,
) -> Option<ListAgentsEntry>
where
    F: FnMut(&SessionId) -> bool,
{
    match &row.entry {
        SubagentListEntry::Diagnostic { id, reason } => {
            let name = row.path.clone().unwrap_or_else(|| id.as_str().to_owned());
            let status = match reason {
                crate::catalog::CatalogDiagnosticReason::Corrupt => ListAgentsStatus::Corrupt,
                crate::catalog::CatalogDiagnosticReason::Unsupported => {
                    ListAgentsStatus::Unsupported
                }
                crate::catalog::CatalogDiagnosticReason::Unavailable => {
                    ListAgentsStatus::Unavailable
                }
            };
            Some(ListAgentsEntry {
                name,
                status,
                description: None,
            })
        }
        SubagentListEntry::Child { id, mode, .. } => {
            if !mode.is_continuable() {
                return None;
            }
            let name = row.path.clone().unwrap_or_else(|| id.as_str().to_owned());
            let status = if is_agent_running(id) {
                ListAgentsStatus::Running
            } else {
                ListAgentsStatus::Inactive
            };
            Some(ListAgentsEntry {
                name,
                status,
                description: mode.label().map(str::to_owned),
            })
        }
    }
}

/// Render `list_agents` output matching `list-agents.ts:88-96`.
pub fn render_list_agents_output(output: &ListAgentsOutput) -> String {
    let mut lines = Vec::with_capacity(1 + output.agents.len());
    lines.push(format!(
        "Subagent capacity: running={}, limit={}",
        output.running, output.limit
    ));
    for entry in &output.agents {
        match &entry.description {
            Some(desc) => lines.push(format!(
                "{} [{}] — {desc}",
                entry.name,
                entry.status.as_str()
            )),
            None => lines.push(format!("{} [{}]", entry.name, entry.status.as_str())),
        }
    }
    lines.join("\n")
}

/// Validate `wait_agent` `timeout_ms` (`wait-agent.ts:108-111`).
pub fn validate_wait_agent_timeout_ms(raw: Option<i64>) -> Result<u64, SubagentError> {
    let timeout = raw.unwrap_or(DEFAULT_WAIT_TIMEOUT_MS as i64);
    if timeout < MIN_WAIT_TIMEOUT_MS as i64 || timeout > MAX_WAIT_TIMEOUT_MS as i64 {
        return Err(SubagentError::new(
            SubagentErrorCode::WaitInvalidTimeout,
            format!("integer timeout_ms in {MIN_WAIT_TIMEOUT_MS}..={MAX_WAIT_TIMEOUT_MS}"),
            format!("timeout_ms {timeout} is out of range"),
            "harness-subagent::tools::validate_wait_agent_timeout_ms (upstream: packages/subagent/tool-subagent-control/src/wait-agent.ts:108-111)",
            format!("pass timeout_ms between {MIN_WAIT_TIMEOUT_MS} and {MAX_WAIT_TIMEOUT_MS}, or omit for default {DEFAULT_WAIT_TIMEOUT_MS}"),
        ));
    }
    Ok(timeout as u64)
}

/// Render `wait_agent` result JSON matching `wait-agent.ts:104`.
pub fn render_wait_agent_output(timed_out: bool) -> String {
    format!("{{\"timedOut\":{timed_out}}}")
}

/// Pure per-call pending-input deduplication tracker matching `ReportedInput` (`wait-agent.ts:19-55`).
#[derive(Debug, Default)]
pub struct WaitAgentTracker {
    reported: BTreeMap<SessionId, (ToolCallId, BTreeSet<MessageId>)>,
}

impl WaitAgentTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether `pending_next_step` contains any unreported message for `(agent_id, root_call_id)`.
    ///
    /// Returns `true` (meaning `timedOut: false`, new input arrived) and records all pending ids
    /// so a subsequent wait inside the same `root_call_id` does not spin on the same messages.
    pub fn check_new_input(
        &mut self,
        agent_id: &SessionId,
        root_call_id: &ToolCallId,
        pending_next_step: &[MessageId],
    ) -> bool {
        let seen = self
            .reported
            .get(agent_id)
            .filter(|(rc, _)| rc == root_call_id)
            .map(|(_, ids)| ids);
        let has_new = pending_next_step
            .iter()
            .any(|id| seen.is_none_or(|s| !s.contains(id)));
        if has_new {
            let new_set: BTreeSet<MessageId> = pending_next_step.iter().cloned().collect();
            self.reported
                .insert(agent_id.clone(), (root_call_id.clone(), new_set));
        }
        has_new
    }
}

/// Render `send_message` output (`tool-subagent-control/src/index.ts:69-72`).
pub fn render_send_message_output(agent: &str) -> String {
    format!("message delivered to agent {agent}")
}

/// Render `interrupt_agent` output (`tool-subagent-control/src/index.ts:144-147`).
pub fn render_interrupt_agent_output(agent: &str) -> String {
    format!("interrupt requested for agent {agent}")
}

/// Render `subagent:identity` system prompt context (`tool-subagent-control/src/index.ts:95-115`).
pub fn render_subagent_identity_context(
    names: &SubagentMemberNames,
    team_mode_enabled: bool,
) -> String {
    let mut identity = match &names.parent {
        None => format!("You are the root agent. Your name is \"{}\".", names.self_name),
        Some(parent) => format!(
            "You are a subagent delegated by agent \"{parent}\".\nYour name is \"{}\".\nThe root agent of your collaboration tree is \"{ROOT_AGENT_NAME}\".",
            names.self_name
        ),
    };
    let mut guidance = vec![
        "To message other agents, use send_message({ agent: \"<agent-name>\", message: \"...\" })."
            .to_owned(),
    ];
    if names.parent.is_some() && !team_mode_enabled {
        guidance.push(
            "When you finish, use send_message to send a self-contained result to the agent that delegated you. Message any agent as soon as a finding changes what it should do next; sending a message does not end your turn."
                .to_owned(),
        );
    }
    guidance.push("Use list_agents({}) to find your collaborator agents and their names.".to_owned());
    identity.push_str("\n\n");
    identity.push_str(&guidance.join("\n"));
    identity
}

// ---------------------------------------------------------------------------
// harness-core ToolDefinition builders (declared_caps = [] by default)
// ---------------------------------------------------------------------------

/// Shared context for pure-logic subagent & control tools wired into `harness-core::ToolsService`.
///
/// # Capabilities (`declared_caps`)
/// All subagent delegation and control tools default to `declared_caps = []` because they operate
/// purely over the in-memory [`SubagentRuntime`] seam with zero ambient filesystem, network, or
/// subprocess side effects. Hosts attaching an out-of-process or network-backed provider may add
/// minimal required caps via [`SubagentToolContext::with_declared_caps`].
#[derive(Clone)]
pub struct SubagentToolContext {
    pub runtime: Arc<SubagentRuntime>,
    pub caller_id: SessionId,
    pub declared_caps: Vec<Cap>,
}

impl SubagentToolContext {
    pub fn new(runtime: Arc<SubagentRuntime>, caller_id: SessionId) -> Self {
        Self {
            runtime,
            caller_id,
            declared_caps: Vec::new(),
        }
    }

    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

fn subagent_err_to_tool_failure(err: SubagentError) -> ToolFailure {
    ToolFailure::with_info(
        err.found.clone(),
        ToolErrorInfo::new("SubagentError", err.as_str()),
    )
}

/// Build the `subagent` delegation [`ToolDefinition`] (`tool-subagent/src/index.ts:200-355`).
pub fn subagent_tool(
    ctx: SubagentToolContext,
    config: ToolSubagentConfig,
    model_policy: Option<ModelSelectionPolicy>,
    parent_selection: Option<AgentModelSelection>,
) -> ToolDefinition {
    let tool_name = config.tool_name.clone();
    // A1: derive delegation wording dynamically from bound provider's inherits_parent_context()
    // (`tool-subagent/src/index.ts:115-136, 200-210`), falling back to `false` if unbound.
    let inherits_parent_context = ctx
        .runtime
        .get_provider(&config.provider)
        .is_some_and(|p| p.inherits_parent_context());
    let (wording, _) = provider_wording(inherits_parent_context);
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(tool_name, wording, move |req: &ToolExecutionRequest| {
        let args = parse_subagent_args(&req.arguments)?;
        let presets = SubagentPresetSelection::new(config.preset_config.clone())
            .map_err(subagent_err_to_tool_failure)?;
        let resolved_preset = presets
            .resolve(args.agent_preset.as_deref())
            .map_err(subagent_err_to_tool_failure)?;
        let resolved_options = requested_agent_options(
            config.agent_options.as_ref(),
            &args.model_request,
            config.model_selection,
            model_policy.as_ref(),
            parent_selection.as_ref(),
        )
        .map_err(subagent_err_to_tool_failure)?;
        let max_depth = ctx.runtime.resolve_max_depth(config.max_depth);
        let activation = ctx
            .runtime
            .start_activation(SubagentActivationSpec {
                provider: config.provider.clone(),
                label: args.description,
                name: args.name,
                child_id: None,
                delivery: SubagentDeliveryPolicy::Parent,
                cwd: None,
                agent_preset: resolved_preset,
                prompt: vec![args.prompt],
                parent_id: ctx.caller_id.clone(),
                agent_options: resolved_options,
                max_depth,
            })
            .map_err(subagent_err_to_tool_failure)?;
        let (_child_id, _run_id, name) = activation.detach();
        Ok(ToolExecutionSuccess::text(render_subagent_start_output(&name)))
    });
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build the `list_agents` [`ToolDefinition`] (`tool-subagent-control/src/list-agents.ts:45-112`).
pub fn list_agents_tool(ctx: SubagentToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "list_agents",
        "List your entire subagent tree: the root agent and all reachable continuable descendants.",
        move |_req: &ToolExecutionRequest| {
            let root = ctx
                .runtime
                .root_of(&ctx.caller_id)
                .map_err(subagent_err_to_tool_failure)?;
            let cap = ctx
                .runtime
                .capacity_of(&ctx.caller_id)
                .map_err(subagent_err_to_tool_failure)?;
            let descendants = ctx
                .runtime
                .list_descendants(&root)
                .map_err(subagent_err_to_tool_failure)?;
            let mut agents = vec![ListAgentsEntry {
                name: ROOT_AGENT_NAME.to_owned(),
                status: if ctx.runtime.is_agent_running(&root) {
                    ListAgentsStatus::Running
                } else {
                    ListAgentsStatus::Inactive
                },
                description: Some("root agent".to_owned()),
            }];
            for row in &descendants {
                if let Some(entry) =
                    project_list_agents_entry(row, |id| ctx.runtime.is_agent_running(id))
                {
                    agents.push(entry);
                }
            }
            let out = ListAgentsOutput {
                running: cap.running,
                limit: cap.limit,
                agents,
            };
            Ok(ToolExecutionSuccess::text(render_list_agents_output(&out)))
        },
    );
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build a pure-logic `send_message` [`ToolDefinition`] (`tool-subagent-control/src/index.ts:44-84`).
///
/// Resolves `agent` via [`SubagentRuntime::resolve_name`], rejects self-messaging with
/// `UNAUTHORIZED`, and invokes the injected pure/in-memory `deliver` callback.
pub fn send_message_tool<F>(ctx: SubagentToolContext, deliver: F) -> ToolDefinition
where
    F: Fn(&SessionId, &SessionId, &str) -> Result<MessageId, SubagentError>
        + Send
        + Sync
        + 'static,
{
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "send_message",
        "Send a message to another agent in your subagent tree.",
        move |req: &ToolExecutionRequest| {
            let map = req.arguments.as_map().ok_or_else(|| {
                ToolFailure::with_info(
                    "send_message expects structured map arguments",
                    ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
                )
            })?;
            let agent_name = map
                .get("agent")
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ToolFailure::with_info(
                        "`agent` must be a non-empty string",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
                    )
                })?;
            let message = map
                .get("message")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolFailure::with_info(
                        "`message` must be a non-empty string",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
                    )
                })?;
            let target_id = ctx
                .runtime
                .resolve_name(&ctx.caller_id, agent_name)
                .map_err(subagent_err_to_tool_failure)?;
            if target_id == ctx.caller_id {
                return Err(subagent_err_to_tool_failure(SubagentError::new(
                    SubagentErrorCode::Unauthorized,
                    "another agent in the subagent tree",
                    "send_message requires another agent in the subagent tree",
                    "harness-subagent::tools::send_message_tool (upstream: packages/subagent/subagent/src/manager.ts:555)",
                    "address a different agent in the tree",
                )));
            }
            let _msg_id = deliver(&ctx.caller_id, &target_id, message)
                .map_err(subagent_err_to_tool_failure)?;
            Ok(ToolExecutionSuccess::text(render_send_message_output(
                agent_name,
            )))
        },
    );
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build the `interrupt_agent` [`ToolDefinition`] (`tool-subagent-control/src/index.ts:124-160`).
pub fn interrupt_agent_tool(ctx: SubagentToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "interrupt_agent",
        "Ask a subagent to stop its current work.",
        move |req: &ToolExecutionRequest| {
            let agent_name = req
                .arguments
                .as_map()
                .and_then(|m| m.get("agent"))
                .map(String::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ToolFailure::with_info(
                        "`agent` must be a non-empty string",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
                    )
                })?;
            let target_id = ctx
                .runtime
                .resolve_name(&ctx.caller_id, agent_name)
                .map_err(subagent_err_to_tool_failure)?;
            ctx.runtime
                .interrupt(
                    &target_id,
                    &SubagentInterruptAuthority::Ancestor {
                        agent_id: ctx.caller_id.clone(),
                    },
                )
                .map_err(subagent_err_to_tool_failure)?;
            Ok(ToolExecutionSuccess::text(render_interrupt_agent_output(
                agent_name,
            )))
        },
    );
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build a pure-logic `wait_agent` [`ToolDefinition`] backed by an injected pending-inbox probe
/// (`tool-subagent-control/src/wait-agent.ts:88-119`, non-blocking pure logic; never sleeps).
pub fn wait_agent_tool<F>(
    ctx: SubagentToolContext,
    tracker: Arc<Mutex<WaitAgentTracker>>,
    pending_next_step_probe: F,
) -> ToolDefinition
where
    F: Fn(&SessionId) -> Vec<MessageId> + Send + Sync + 'static,
{
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "wait_agent",
        "Wait for input at your next step, returning immediately if new input is pending.",
        move |req: &ToolExecutionRequest| {
            let raw_timeout = match req.arguments.as_map().and_then(|m| m.get("timeout_ms")) {
                None => None,
                Some(s) => {
                    let parsed = s.parse::<i64>().map_err(|_| {
                        ToolFailure::with_info(
                            "timeout_ms must be an integer from 10000 through 3600000",
                            ToolErrorInfo::new("AgentWaitError", "WAIT_INVALID_TIMEOUT"),
                        )
                    })?;
                    Some(parsed)
                }
            };
            let _timeout_ms =
                validate_wait_agent_timeout_ms(raw_timeout).map_err(subagent_err_to_tool_failure)?;
            // Verify caller is live in the runtime
            let _ = ctx
                .runtime
                .root_of(&ctx.caller_id)
                .map_err(|_| {
                    ToolFailure::with_info(
                        "wait_agent requires the exact live calling agent",
                        ToolErrorInfo::new("AgentWaitError", "WAIT_UNAVAILABLE"),
                    )
                })?;
            let pending = pending_next_step_probe(&ctx.caller_id);
            let mut guard = tracker.lock().map_err(|_| {
                ToolFailure::with_info(
                    "wait_agent tracker unavailable",
                    ToolErrorInfo::new("AgentWaitError", "WAIT_UNAVAILABLE"),
                )
            })?;
            let has_new = guard.check_new_input(&ctx.caller_id, &req.call_id, &pending);
            Ok(ToolExecutionSuccess::text(render_wait_agent_output(
                !has_new,
            )))
        },
    );
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::SubagentRuntimeConfig;
    use crate::types::SubagentCapabilities;
    use harness_caps::{CapabilityGate, Grant};
    use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};

    struct TestLocalProvider;

    impl SubagentProvider for TestLocalProvider {
        fn name(&self) -> &str {
            "spawn"
        }
        fn capabilities(&self) -> SubagentCapabilities {
            SubagentCapabilities {
                agent_options: true,
                agent_preset: true,
                depth_limit: true,
            }
        }
        fn inherits_parent_context(&self) -> bool {
            false
        }
        fn continuable(&self) -> bool {
            true
        }
    }

    #[test]
    fn model_and_preset_selection_and_list_models_rendering() {
        let presets = SubagentPresetSelection::new(PresetSelectionConfig {
            agent_preset: Some("coder".to_owned()),
            allowed_agent_presets: Some(vec!["coder".to_owned(), "reviewer".to_owned()]),
        })
        .unwrap();
        assert_eq!(presets.resolve(None).unwrap().as_deref(), Some("coder"));
        assert_eq!(
            presets.resolve(Some("reviewer")).unwrap().as_deref(),
            Some("reviewer")
        );
        assert_eq!(
            presets.resolve(Some("unknown")).unwrap_err().code,
            SubagentErrorCode::PresetNotAllowed
        );

        let policy = ModelSelectionPolicy {
            routes: vec![AllowedModelRoute {
                provider: "deepseek".to_owned(),
                model: "deepseek-reasoner".to_owned(),
            }],
        };
        assert!(assert_allowed_model_routes(&policy.routes).is_ok());

        // Partial route rejected
        let partial = delegation_model_request(Some("deepseek"), None, None);
        assert_eq!(
            requested_agent_options(None, &partial, true, Some(&policy), None)
                .unwrap_err()
                .code,
            SubagentErrorCode::ModelUnavailable
        );

        // Disallowed route rejected
        let denied = delegation_model_request(Some("openai"), Some("gpt-5"), None);
        assert_eq!(
            requested_agent_options(None, &denied, true, Some(&policy), None)
                .unwrap_err()
                .code,
            SubagentErrorCode::ModelRouteNotAllowed
        );

        // Allowed route clears inherited effort when omitted
        let configured = SubagentAgentOptions {
            reasoning_effort: Some("low".to_owned()),
            ..Default::default()
        };
        let allowed = delegation_model_request(Some("deepseek"), Some("deepseek-reasoner"), None);
        let merged = requested_agent_options(Some(&configured), &allowed, true, Some(&policy), None)
            .unwrap()
            .unwrap();
        assert_eq!(merged.reasoning_effort, None);

        // list_subagent_models rendering
        let catalog = vec![LlmProviderCatalogEntry {
            id: "deepseek".to_owned(),
            name: "DeepSeek".to_owned(),
            models: vec![ModelCatalogEntry {
                id: "deepseek-reasoner".to_owned(),
                name: "DeepSeek R1".to_owned(),
                description: Some("Reasoning model".to_owned()),
                default_effort: Some("medium".to_owned()),
                efforts: vec![ModelEffortInfo {
                    id: "medium".to_owned(),
                    name: "Medium".to_owned(),
                    description: None,
                }],
            }],
        }];
        let prov_list = render_list_subagent_models(&catalog, &policy, None, None).unwrap();
        assert_eq!(prov_list, "deepseek — DeepSeek");
        let detail = render_list_subagent_models(
            &catalog,
            &policy,
            Some("deepseek"),
            Some("deepseek-reasoner"),
        )
        .unwrap();
        assert!(detail.contains("medium (default) — Medium"));
    }

    #[test]
    fn subagent_and_control_tools_execute_through_harness_core_tools_service() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
        let root_id = SessionId::new("root-1").unwrap();
        rt.register_root(root_id.clone(), "/repo", None).unwrap();
        let _reg = rt.register_provider(Arc::new(TestLocalProvider)).unwrap();

        let ctx = SubagentToolContext::new(Arc::clone(&rt), root_id.clone());
        let sub_t = subagent_tool(ctx.clone(), ToolSubagentConfig::new("spawn"), None, None);
        let list_t = list_agents_tool(ctx.clone());
        let intr_t = interrupt_agent_tool(ctx.clone());
        let wait_tracker = Arc::new(Mutex::new(WaitAgentTracker::new()));
        let pending_msg = MessageId::new("m-1").unwrap();
        let wait_t = wait_agent_tool(ctx, Arc::clone(&wait_tracker), move |_| {
            vec![pending_msg.clone()]
        });

        // Default declared_caps = [] (pure in-memory runtime coordination)
        assert!(sub_t.declared_caps().is_empty());
        assert!(list_t.declared_caps().is_empty());
        assert!(intr_t.declared_caps().is_empty());
        assert!(wait_t.declared_caps().is_empty());

        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let _d1 = svc.register(sub_t).unwrap();
        let _d2 = svc.register(list_t).unwrap();
        let _d3 = svc.register(intr_t).unwrap();
        let _d4 = svc.register(wait_t).unwrap();

        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);

        // Start a child via subagent tool
        let start_out = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c1").unwrap(),
                    "subagent",
                    ToolInput::map([
                        ("description", "audit api"),
                        ("name", "auditor"),
                        ("prompt", "check all endpoints"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(start_out.content(), &["started subagent auditor"]);

        // list_agents renders capacity + lead + auditor
        let list_out = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c2").unwrap(),
                    "list_agents",
                    ToolInput::map(Vec::<(&str, &str)>::new()),
                ),
                &gate,
            )
            .unwrap();
        assert!(list_out.content()[0].contains("Subagent capacity: running=1, limit=8"));
        assert!(list_out.content()[0].contains("lead [inactive] — root agent"));
        assert!(list_out.content()[0].contains("auditor [running] — audit api"));

        // interrupt_agent stops auditor
        let intr_out = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c3").unwrap(),
                    "interrupt_agent",
                    ToolInput::map([("agent", "auditor")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(
            intr_out.content(),
            &["interrupt requested for agent auditor"]
        );

        // wait_agent rejects out-of-range timeout
        let bad_wait = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c4").unwrap(),
                    "wait_agent",
                    ToolInput::map([("timeout_ms", "500")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(bad_wait.is_error());
        assert_eq!(
            bad_wait.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "WAIT_INVALID_TIMEOUT"
        );

        // wait_agent returns timedOut=false on first call, then timedOut=true on repeat with same call_id
        let w1 = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c5").unwrap(),
                    "wait_agent",
                    ToolInput::map([("timeout_ms", "15000")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(w1.content(), &[r#"{"timedOut":false}"#]);
        let w2 = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c5").unwrap(),
                    "wait_agent",
                    ToolInput::map([("timeout_ms", "15000")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(w2.content(), &[r#"{"timedOut":true}"#]);

        // Clean up active children
        rt.drain_all().unwrap();
    }

    struct TestForkProvider;

    impl SubagentProvider for TestForkProvider {
        fn name(&self) -> &str {
            "fork"
        }
        fn capabilities(&self) -> SubagentCapabilities {
            SubagentCapabilities {
                agent_options: true,
                agent_preset: false,
                depth_limit: true,
            }
        }
        fn inherits_parent_context(&self) -> bool {
            true
        }
        fn continuable(&self) -> bool {
            true
        }
    }

    #[test]
    fn a1_subagent_tool_selects_wording_from_provider_inherits_context() {
        let rt = SubagentRuntime::new(SubagentRuntimeConfig::default()).unwrap();
        let root_id = SessionId::new("root-a1").unwrap();
        rt.register_root(root_id.clone(), "/repo", None).unwrap();
        let _spawn_reg = rt.register_provider(Arc::new(TestLocalProvider)).unwrap();
        let _fork_reg = rt.register_provider(Arc::new(TestForkProvider)).unwrap();

        let ctx = SubagentToolContext::new(Arc::clone(&rt), root_id);

        // Fork provider (inherits_parent_context = true) gets inherits wording
        let mut fork_cfg = ToolSubagentConfig::new("fork");
        fork_cfg.tool_name = "subagent_fork".to_owned();
        let fork_tool = subagent_tool(ctx.clone(), fork_cfg, None, None);
        assert_eq!(fork_tool.description(), provider_wording(true).0);
        assert!(fork_tool.description().contains("inherits this conversation"));

        // Normal provider (inherits_parent_context = false) gets self-contained wording
        let spawn_tool = subagent_tool(ctx.clone(), ToolSubagentConfig::new("spawn"), None, None);
        assert_eq!(spawn_tool.description(), provider_wording(false).0);
        assert!(spawn_tool.description().contains("self-contained"));

        // Unregistered provider falls back safely to self-contained wording (false)
        let missing_tool = subagent_tool(ctx, ToolSubagentConfig::new("unbound"), None, None);
        assert_eq!(missing_tool.description(), provider_wording(false).0);
    }
}
