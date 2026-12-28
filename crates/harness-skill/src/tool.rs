//! Model-facing `skill` loader tool, catalog rendering, SHA-256 catalog digest, and `/name`
//! user-gesture extraction pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/tool-skill/src/index.ts:31-475`
//!     (`DEFAULT_CATALOG_DESCRIPTION_MAX_LENGTH`, `SkillCatalogSource`, `Config`,
//!     `usable`, `located`, `skill` tool execution, `renderCatalogMessage`, `renderCatalogUpdate`,
//!     `incompleteCatalogNotice`, `renderCatalogEntries`, `digestCatalogEntries`,
//!     `catalogDescription`, `invokedSkillNames`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`skill_tool`
//!     defaults `declared_caps = []` for pure in-memory registry lookup; callers wiring a
//!     filesystem-backed provider can opt into `[Cap::Fs]` via `SkillToolContext::with_declared_caps`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure tool logic over
//!     injected `Arc<SkillRegistry>`, zero direct filesystem or network calls)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` SHA-256 implementation for `digest_catalog_entries` matching Node's
//!     `createHash('sha256')` over canonical JSON entry lines (`tool-skill/src/index.ts:355-363`).
//!   - Cordis `agent/pre-step` hook wiring and `Session` surface history replay (`catalogHistory`)
//!     are deferred; pure helpers `render_catalog_message`, `render_catalog_update`,
//!     `digest_catalog_entries`, `invoked_skill_names`, and `execute_skill_load` expose the full
//!     pure-logic contract directly.

use std::collections::BTreeSet;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_settings::SettingValue;

use crate::error::SkillError;
use crate::seam::{
    escape_text, is_model_invocable, is_skill_name, is_user_invocable, render_skill_content,
    SkillLookupOptions, SkillRegistry, SkillResourceBase, SkillSummary, SkillViewOptions,
};

/// Default maximum normalized description length rendered in the session catalog
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:31`).
pub const DEFAULT_CATALOG_DESCRIPTION_MAX_LENGTH: usize = 500;

/// Minimum allowed `catalog_description_max_length` (`tool-skill/src/index.ts:98`).
pub const MIN_CATALOG_DESCRIPTION_MAX_LENGTH: usize = 3;

/// One published skill catalog entry (`tool-skill/src/index.ts:45`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillCatalogEntry {
    pub name: String,
    pub description: String,
}

/// Durable metadata recorded beside a published session skill catalog
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:38-46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillCatalogSource {
    pub update: bool,
    pub incomplete: bool,
    pub entries: Vec<SkillCatalogEntry>,
}

impl SkillCatalogSource {
    /// Fixed durable source kind (`"skill-catalog"`).
    pub const KIND: &'static str = "skill-catalog";
    /// Fixed context form (`"catalog"`).
    pub const FORM: &'static str = "catalog";
}

/// Rendered `<system-reminder>` catalog message plus its durable [`SkillCatalogSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedCatalogMessage {
    pub text: String,
    pub source: SkillCatalogSource,
}

/// Configuration for the `skill` tool and catalog renderer
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:73-86`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSkillConfig {
    /// Maximum normalized description length (`>= 3`, default `500`).
    pub catalog_description_max_length: usize,
    /// Exact skill names omitted from catalog, named loads, and user invocations.
    pub excluded_skills: BTreeSet<String>,
}

impl Default for ToolSkillConfig {
    fn default() -> Self {
        Self {
            catalog_description_max_length: DEFAULT_CATALOG_DESCRIPTION_MAX_LENGTH,
            excluded_skills: BTreeSet::new(),
        }
    }
}

impl ToolSkillConfig {
    /// Validate configuration bounds and excluded skill names
    /// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:97-103`).
    pub fn validate(&self) -> Result<(), SkillError> {
        let location =
            "harness-skill::tool::ToolSkillConfig::validate (upstream: packages/skill/tool-skill/src/index.ts:97-103)";
        if self.catalog_description_max_length < MIN_CATALOG_DESCRIPTION_MAX_LENGTH {
            return Err(SkillError::invalid_definition(
                format!("catalogDescriptionMaxLength >= {MIN_CATALOG_DESCRIPTION_MAX_LENGTH}"),
                format!(
                    "catalogDescriptionMaxLength == {}",
                    self.catalog_description_max_length
                ),
                location,
                "set catalog_description_max_length to an integer >= 3",
            ));
        }
        for name in &self.excluded_skills {
            if !is_skill_name(name) {
                return Err(SkillError::invalid_definition(
                    "valid kebab-case skill name in excludedSkills",
                    format!("invalid excluded skill name \"{name}\""),
                    location,
                    "use valid kebab-case skill names in excluded_skills",
                ));
            }
        }
        Ok(())
    }
}

/// Structured output returned by [`execute_skill_load`]
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:144-184`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillToolOutput {
    pub name: String,
    pub provider: String,
    pub resource_base: Option<SkillResourceBase>,
    pub content: String,
    pub rendered: String,
}

/// Dependency context injected into [`skill_tool`].
///
/// `declared_caps` defaults to empty `[]` (Blood Invariant #2) because the tool only reads from
/// the injected [`SkillRegistry`] abstraction. When backed by [`crate::FileSystemSkillProvider`],
/// callers may declare `[Cap::Fs]` via [`Self::with_declared_caps`].
#[derive(Clone)]
pub struct SkillToolContext {
    pub registry: Arc<SkillRegistry>,
    pub config: ToolSkillConfig,
    pub view: SkillViewOptions,
    pub switchable: bool,
    pub local_alias: Option<String>,
    pub declared_caps: Vec<Cap>,
}

impl SkillToolContext {
    /// Construct a pure context with default `declared_caps = []`.
    pub fn new(registry: Arc<SkillRegistry>) -> Self {
        Self {
            registry,
            config: ToolSkillConfig::default(),
            view: SkillViewOptions::default(),
            switchable: false,
            local_alias: None,
            declared_caps: Vec::new(),
        }
    }

    /// Override [`ToolSkillConfig`].
    pub fn with_config(mut self, config: ToolSkillConfig) -> Self {
        self.config = config;
        self
    }

    /// Set the [`SkillViewOptions`] used for lookups.
    pub fn with_view(mut self, view: SkillViewOptions) -> Self {
        self.view = view;
        self
    }

    /// Declare explicit host capabilities (e.g. `[Cap::Fs]` when wired to filesystem discovery).
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }

    /// Collect the model-visible catalog snapshot entries and completeness flag.
    pub fn catalog_snapshot(&self) -> Result<(Vec<SkillCatalogEntry>, bool), SkillError> {
        self.config.validate()?;
        let snapshot = self.registry.snapshot(&self.view)?;
        let visible = filter_model_visible_skills(
            &snapshot.skills,
            &self.config.excluded_skills,
            &self.view.lookup,
        );
        let entries = catalog_source_entries(&visible, self.config.catalog_description_max_length);
        Ok((entries, snapshot.complete))
    }
}

/// Normalize whitespace and truncate a skill description to `max_length` Unicode scalar values
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:435-438`).
pub fn catalog_description(value: &str, max_length: usize) -> String {
    let normalized: String = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let char_count = normalized.chars().count();
    if char_count <= max_length {
        return normalized;
    }
    let keep = max_length.saturating_sub(3);
    let prefix: String = normalized.chars().take(keep).collect();
    format!("{prefix}...")
}

/// Project skill summaries into durable catalog entries (`tool-skill/src/index.ts:62-70`).
pub fn catalog_source_entries(
    skills: &[SkillSummary],
    description_max_length: usize,
) -> Vec<SkillCatalogEntry> {
    skills
        .iter()
        .map(|s| SkillCatalogEntry {
            name: s.name.clone(),
            description: catalog_description(&s.description, description_max_length),
        })
        .collect()
}

/// Whether `skill` is usable on the lookup's execution host (`tool-skill/src/index.ts:118-123`).
pub fn is_skill_usable(lookup: &SkillLookupOptions, skill: &SkillSummary) -> bool {
    let Some(ref host) = lookup.host else {
        return true;
    };
    if !lookup.host_is_only_machine {
        return true;
    }
    match &skill.resource_base {
        None | Some(SkillResourceBase::Url { .. }) => true,
        Some(SkillResourceBase::Directory { host: dir_host, .. }) => {
            dir_host.as_deref() == Some(host.as_str())
        }
        Some(SkillResourceBase::Opaque { .. }) => false,
    }
}

/// Adjust directory resource base host annotation according to `switchable`
/// (`tool-skill/src/index.ts:126-132`).
pub fn located_resource_base(
    base: Option<&SkillResourceBase>,
    switchable: bool,
    local_alias: Option<&str>,
) -> Option<SkillResourceBase> {
    let base = base?;
    match base {
        SkillResourceBase::Directory { path, host } => {
            if !switchable || local_alias.is_none() {
                Some(SkillResourceBase::Directory {
                    path: path.clone(),
                    host: None,
                })
            } else {
                Some(SkillResourceBase::Directory {
                    path: path.clone(),
                    host: host
                        .clone()
                        .or_else(|| local_alias.map(str::to_owned)),
                })
            }
        }
        other => Some(other.clone()),
    }
}

/// Filter summaries down to model-invocable, non-excluded, host-usable entries
/// (`tool-skill/src/index.ts:247`).
pub fn filter_model_visible_skills(
    skills: &[SkillSummary],
    excluded: &BTreeSet<String>,
    lookup: &SkillLookupOptions,
) -> Vec<SkillSummary> {
    skills
        .iter()
        .filter(|s| {
            is_model_invocable(s.invocation)
                && !excluded.contains(&s.name)
                && is_skill_usable(lookup, s)
        })
        .cloned()
        .collect()
}

/// Filter summaries down to user-invocable, non-excluded, host-usable entries.
pub fn filter_user_visible_skills(
    skills: &[SkillSummary],
    excluded: &BTreeSet<String>,
    lookup: &SkillLookupOptions,
) -> Vec<SkillSummary> {
    skills
        .iter()
        .filter(|s| {
            is_user_invocable(s.invocation)
                && !excluded.contains(&s.name)
                && is_skill_usable(lookup, s)
        })
        .cloned()
        .collect()
}

/// Render catalog bullet lines (`tool-skill/src/index.ts:347-349`).
pub fn render_catalog_entries(entries: &[SkillCatalogEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|e| format!("- `{}`: {}", e.name, escape_text(&e.description)))
        .collect()
}

fn incomplete_catalog_notice() -> &'static str {
    "Some skills could not be checked. Only confirmed skills are listed; a lower-priority definition of the same name may be selected when a preferred source is unavailable. Discovery will be retried on the next request."
}

/// Render the initial session skill catalog message
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:275-298`).
pub fn render_catalog_message(
    entries: &[SkillCatalogEntry],
    incomplete: bool,
) -> RenderedCatalogMessage {
    let mut lines: Vec<String> = Vec::new();
    lines.push("<system-reminder>".to_owned());
    lines.push(if entries.is_empty() {
        "No skills could be confirmed in this discovery attempt.".to_owned()
    } else {
        "A skill is a reusable set of task-specific instructions. The following skills are available in this session:".to_owned()
    });
    lines.push(String::new());
    lines.push("<available_skills>".to_owned());
    lines.extend(render_catalog_entries(entries));
    lines.push("</available_skills>".to_owned());
    lines.push(String::new());
    if incomplete {
        lines.push(incomplete_catalog_notice().to_owned());
        lines.push(String::new());
    }
    lines.push(if entries.is_empty() {
        "Wait for an updated catalog before calling the `skill` tool. Do not infer skill instructions from an empty catalog.".to_owned()
    } else {
        "If the user names a skill, or the task clearly matches a skill's description, call the `skill` tool with the exact skill name before taking task actions. Load all applicable skills, then follow their full instructions. This catalog contains summaries only; do not infer or follow a skill's instructions until it has been loaded.".to_owned()
    });
    lines.push("A user may also invoke a skill directly; its <skill_content> block then appears in this conversation. Follow it, and do not call the `skill` tool again for that skill.".to_owned());
    lines.push("</system-reminder>".to_owned());

    RenderedCatalogMessage {
        text: lines.join("\n"),
        source: SkillCatalogSource {
            update: false,
            incomplete,
            entries: entries.to_vec(),
        },
    }
}

/// Render a replacement session skill catalog message
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:300-335`).
pub fn render_catalog_update(
    entries: &[SkillCatalogEntry],
    incomplete: bool,
) -> RenderedCatalogMessage {
    let mut lines: Vec<String> = Vec::new();
    lines.push("<system-reminder>".to_owned());
    lines.push(if incomplete {
        "Skill discovery is incomplete. This catalog of currently available skills replaces every earlier available-skills list in this session:".to_owned()
    } else {
        "The available skill catalog changed. This complete catalog replaces every earlier available-skills list in this session:".to_owned()
    });
    lines.push(String::new());
    lines.push("<available_skills>".to_owned());
    lines.extend(render_catalog_entries(entries));
    lines.push("</available_skills>".to_owned());
    lines.push(String::new());
    if incomplete {
        lines.push(incomplete_catalog_notice().to_owned());
        lines.push(String::new());
    }
    if entries.is_empty() {
        lines.push(if incomplete {
            "No skills could be confirmed in this discovery attempt. Do not use names from earlier skill catalogs.".to_owned()
        } else {
            "No skills are currently available through the `skill` tool. Do not use names from earlier skill catalogs.".to_owned()
        });
        lines.push("A user may still invoke a skill directly; its <skill_content> block then appears in this conversation. Follow it, and do not call the `skill` tool for it.".to_owned());
    } else {
        lines.push("Use only names in this replacement catalog. If the user names a listed skill, or the task clearly matches its description, call the `skill` tool with the exact name before acting.".to_owned());
        lines.push("A user may also invoke a skill directly; its <skill_content> block then appears in this conversation. Follow it, and do not call the `skill` tool again for that skill.".to_owned());
    }
    lines.push("</system-reminder>".to_owned());

    RenderedCatalogMessage {
        text: lines.join("\n"),
        source: SkillCatalogSource {
            update: true,
            incomplete,
            entries: entries.to_vec(),
        },
    }
}

/// Compute the deterministic SHA-256 hex digest of catalog entries + completeness flag
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:355-363`).
pub fn digest_catalog_entries(entries: &[SkillCatalogEntry], incomplete: bool) -> String {
    let mut canonical = String::new();
    if incomplete {
        canonical.push_str("incomplete\n");
    }
    for (idx, entry) in entries.iter().enumerate() {
        if idx > 0 {
            canonical.push('\n');
        }
        let pair = SettingValue::Array(vec![
            SettingValue::String(entry.name.clone()),
            SettingValue::String(entry.description.clone()),
        ]);
        canonical.push_str(
            &pair
                .to_json_string()
                .expect("JSON array of strings is infallibly serializable"),
        );
    }
    sha256_hex(canonical.as_bytes())
}

/// Extract whitespace-bounded `/name` skill invocation tokens from direct user text blocks,
/// deduplicated in first-seen order (`upstream/dsh/packages/skill/tool-skill/src/index.ts:452-475`).
///
/// Mirrors `/(^|\s)\/([a-z0-9]+(?:-[a-z0-9]+)*)(?=\s|$)/g`, keeping file paths (`/usr/bin`) and
/// fractions (`5/8`) out.
pub fn invoked_skill_names(user_text_blocks: &[&str]) -> Vec<String> {
    let mut names = Vec::new();
    for block in user_text_blocks {
        for token in block.split_whitespace() {
            let Some(rest) = token.strip_prefix('/') else {
                continue;
            };
            if is_skill_name(rest) && !names.iter().any(|existing| existing == rest) {
                names.push(rest.to_owned());
            }
        }
    }
    names
}

/// Execute the `skill` tool load logic directly
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:185-210`).
pub fn execute_skill_load(
    ctx: &SkillToolContext,
    name: &str,
) -> Result<SkillToolOutput, SkillError> {
    let location =
        "harness-skill::tool::execute_skill_load (upstream: packages/skill/tool-skill/src/index.ts:185-210)";
    ctx.config.validate()?;
    if !is_skill_name(name) {
        return Err(SkillError::invalid_definition(
            "valid kebab-case skill name",
            format!("invalid skill name \"{name}\""),
            location,
            "pass an exact kebab-case skill name from the session skill catalog",
        ));
    }

    let list = ctx.registry.list(&ctx.view)?;
    let summary = list
        .into_iter()
        .find(|s| s.name == name && is_skill_usable(&ctx.view.lookup, s));
    let Some(summary) = summary else {
        return Err(SkillError::not_found(
            format!("visible skill named `{name}`"),
            format!("skill \"{name}\" is unknown or no longer available"),
            location,
            "choose an available skill from the current session skill catalog",
        ));
    };
    if ctx.config.excluded_skills.contains(name) {
        return Err(SkillError::not_found(
            format!("non-excluded skill named `{name}`"),
            format!("skill \"{name}\" is unknown or no longer available"),
            location,
            "choose a skill that is not excluded by configuration",
        ));
    }
    if !is_model_invocable(summary.invocation) {
        return Err(SkillError::not_model_invocable(
            format!("model-invocable skill `{name}`"),
            format!("skill \"{name}\" is not available for model invocation"),
            location,
            "do not call the `skill` tool for a model-disabled skill; the user may invoke it directly",
        ));
    }

    let skill = ctx.registry.get(name, &ctx.view)?;
    let Some(skill) = skill else {
        return Err(SkillError::not_found(
            format!("loadable skill named `{name}`"),
            format!("skill \"{name}\" is unknown or no longer available"),
            location,
            "refresh the catalog and select an available skill",
        ));
    };
    if !is_skill_usable(&ctx.view.lookup, &skill.summary) {
        return Err(SkillError::not_found(
            format!("host-usable skill `{name}`"),
            format!("skill \"{name}\" is unknown or no longer available"),
            location,
            "select a skill whose resources are available on the current host",
        ));
    }
    if !is_model_invocable(skill.summary.invocation) {
        return Err(SkillError::not_model_invocable(
            format!("model-invocable skill `{name}`"),
            format!("skill \"{name}\" is not available for model invocation"),
            location,
            "do not call the `skill` tool for a model-disabled skill",
        ));
    }

    let resource_base = located_resource_base(
        skill.summary.resource_base.as_ref(),
        ctx.switchable,
        ctx.local_alias.as_deref(),
    );
    let rendered = render_skill_content(
        &skill.summary.name,
        &skill.summary.provider,
        resource_base.as_ref(),
        &skill.content,
    );

    Ok(SkillToolOutput {
        name: skill.summary.name,
        provider: skill.summary.provider,
        resource_base,
        content: skill.content,
        rendered,
    })
}

/// Construct the model-facing `skill` [`ToolDefinition`]
/// (`upstream/dsh/packages/skill/tool-skill/src/index.ts:134-213`).
///
/// By default `declared_caps` is `[]` (empty, Blood Invariant #2) when `ctx.declared_caps` is
/// empty, or uses the explicit minimal caps declared on `ctx` (e.g. `[Cap::Fs]`).
pub fn skill_tool(ctx: SkillToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "skill",
        "Load the full instructions for a skill. Call it before acting on a task that names or clearly matches a skill in the session skill catalog.",
        move |req| {
            let name = parse_skill_tool_name(req)?;
            if !is_skill_name(&name) {
                return Err(ToolFailure::with_info(
                    format!("invalid skill name \"{name}\""),
                    ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                ));
            }
            let output = execute_skill_load(&ctx, &name).map_err(skill_error_to_tool_failure)?;
            let meta_value = format_skill_output_json(&output);
            Ok(ToolExecutionSuccess::new(meta_value, vec![output.rendered]))
        },
    );
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

fn parse_skill_tool_name(req: &ToolExecutionRequest) -> Result<String, ToolFailure> {
    match &req.arguments {
        ToolInput::Map(map) => map.get("name").cloned().ok_or_else(|| {
            ToolFailure::with_info(
                "missing required argument `name`",
                ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
            )
        }),
        ToolInput::Text(raw) => {
            let val = SettingValue::from_json_str(raw).map_err(|_| {
                ToolFailure::with_info(
                    "invalid JSON object for `skill` arguments",
                    ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                )
            })?;
            let obj = val.as_object().ok_or_else(|| {
                ToolFailure::with_info(
                    "arguments must be a JSON object with string `name`",
                    ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                )
            })?;
            obj.get("name")
                .and_then(SettingValue::as_str)
                .map(str::to_owned)
                .ok_or_else(|| {
                    ToolFailure::with_info(
                        "missing required string argument `name`",
                        ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
                    )
                })
        }
    }
}

fn skill_error_to_tool_failure(err: SkillError) -> ToolFailure {
    ToolFailure::with_info(
        err.found.clone(),
        ToolErrorInfo::new("SkillError", err.as_str()),
    )
}

fn format_skill_output_json(output: &SkillToolOutput) -> String {
    let mut pairs: Vec<(&str, SettingValue)> = vec![
        ("name", SettingValue::String(output.name.clone())),
        ("provider", SettingValue::String(output.provider.clone())),
        ("content", SettingValue::String(output.content.clone())),
    ];
    if let Some(ref base) = output.resource_base {
        let base_val = match base {
            SkillResourceBase::Directory { path, host } => {
                let mut entries = vec![
                    ("kind", SettingValue::String("directory".to_owned())),
                    ("path", SettingValue::String(path.clone())),
                ];
                if let Some(h) = host {
                    entries.push(("host", SettingValue::String(h.clone())));
                }
                SettingValue::object(entries)
            }
            SkillResourceBase::Url { url } => SettingValue::object([
                ("kind", SettingValue::String("url".to_owned())),
                ("url", SettingValue::String(url.clone())),
            ]),
            SkillResourceBase::Opaque { description } => SettingValue::object([
                ("kind", SettingValue::String("opaque".to_owned())),
                ("description", SettingValue::String(description.clone())),
            ]),
        };
        pairs.push(("resourceBase", base_val));
    }
    SettingValue::object(pairs)
        .to_json_string()
        .expect("JSON object of strings is infallibly serializable")
}

// ---------------------------------------------------------------------------
// Minimal pure-std SHA-256 (FIPS 180-4) for deterministic catalog digest
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seam::{SkillInvocationPolicy, SkillRegistration, SkillSource};
    use harness_caps::CapabilityGate;
    use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
    use harness_types::ToolCallId;

    #[test]
    fn catalog_description_normalizes_whitespace_and_truncates_utf8_safely() {
        assert_eq!(catalog_description("  hello\n\tworld  ", 20), "hello world");
        assert_eq!(catalog_description("你好世界测试", 5), "你好...");
    }

    #[test]
    fn invoked_skill_names_matches_whitespace_bounded_slash_gestures() {
        let found = invoked_skill_names(&[
            "please run /deploy-app and /lint-code now",
            "ignore /usr/bin and 5/8 and /BadName and /deploy-app again",
            "/final-1",
        ]);
        assert_eq!(found, vec!["deploy-app", "lint-code", "final-1"]);
    }

    #[test]
    fn catalog_rendering_and_digest_distinguish_incomplete_state() {
        let entries = vec![SkillCatalogEntry {
            name: "alpha".to_owned(),
            description: "Handle <tags> & docs".to_owned(),
        }];
        let complete_msg = render_catalog_message(&entries, false);
        assert!(complete_msg.text.contains("- `alpha`: Handle &lt;tags&gt; &amp; docs"));
        assert!(!complete_msg.source.incomplete);
        assert!(!complete_msg.source.update);

        let incomplete_update = render_catalog_update(&entries, true);
        assert!(incomplete_update.text.contains("Skill discovery is incomplete."));
        assert!(incomplete_update.source.incomplete);
        assert!(incomplete_update.source.update);

        assert_ne!(
            digest_catalog_entries(&entries, false),
            digest_catalog_entries(&entries, true)
        );
    }

    #[test]
    fn skill_tool_loads_model_invocable_and_rejects_disabled_excluded_and_unknown() {
        let reg = Arc::new(SkillRegistry::new());
        reg.register(
            SkillRegistration {
                path: None,
                name: "review-pr".to_owned(),
                description: "Review pull requests".to_owned(),
                when_to_use: None,
                invocation: None,
                source: SkillSource::Runtime,
                provider: None,
                resource_base: Some(SkillResourceBase::Url {
                    url: "https://example.test/skills/review".to_owned(),
                }),
                content: "Check tests first.".to_owned(),
                metadata: None,
            },
            None,
        )
        .unwrap();
        reg.register(
            SkillRegistration {
                path: None,
                name: "user-only".to_owned(),
                description: "User-triggered only".to_owned(),
                when_to_use: None,
                invocation: Some(SkillInvocationPolicy {
                    model_invocable: false,
                    user_invocable: true,
                }),
                source: SkillSource::Runtime,
                provider: None,
                resource_base: None,
                content: "Secret manual workflow.".to_owned(),
                metadata: None,
            },
            None,
        )
        .unwrap();

        let mut cfg = ToolSkillConfig::default();
        cfg.excluded_skills.insert("excluded-one".to_owned());
        let ctx = SkillToolContext::new(Arc::clone(&reg)).with_config(cfg);

        // Catalog excludes user-only skill
        let (entries, complete) = ctx.catalog_snapshot().unwrap();
        assert!(complete);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "review-pr");

        // Tool dispatch via harness-core ToolsService with default deny-all gate succeeds
        // because default declared_caps is [] for pure in-memory registry lookup
        let tool = skill_tool(ctx);
        assert!(tool.declared_caps().is_empty());

        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let _disp = svc.register(tool).unwrap();
        let gate = CapabilityGate::default();

        let ok_res = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c1").unwrap(),
                    "skill",
                    r#"{"name":"review-pr"}"#,
                ),
                &gate,
            )
            .unwrap();
        assert!(ok_res.is_success());
        assert!(ok_res.content()[0].contains("<skill_content name=\"review-pr\">"));
        assert!(ok_res.content()[0].contains("Check tests first."));

        // Disabled for model -> SKILL_NOT_MODEL_INVOCABLE failure
        let disabled_res = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c2").unwrap(),
                    "skill",
                    r#"{"name":"user-only"}"#,
                ),
                &gate,
            )
            .unwrap();
        assert!(disabled_res.is_error());
        assert_eq!(
            disabled_res
                .as_failure()
                .unwrap()
                .error
                .info
                .as_ref()
                .unwrap()
                .code,
            "SKILL_NOT_MODEL_INVOCABLE"
        );

        // Unknown skill -> SKILL_NOT_FOUND failure
        let missing_res = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("c3").unwrap(),
                    "skill",
                    r#"{"name":"does-not-exist"}"#,
                ),
                &gate,
            )
            .unwrap();
        assert!(missing_res.is_error());
        assert_eq!(
            missing_res
                .as_failure()
                .unwrap()
                .error
                .info
                .as_ref()
                .unwrap()
                .code,
            "SKILL_NOT_FOUND"
        );
    }
}
