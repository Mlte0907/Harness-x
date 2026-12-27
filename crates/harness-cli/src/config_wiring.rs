//! CLI disk `cordis.yml` / `cordis.patch.yml` loading, multi-layer patch composition,
//! `cordis:include` expansion, M1-001 `Loader::plan` topological validation, and secret-free
//! `--dump-config` summary rendering (`M1.5-008`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:176-184,841-855` (`composeEntries` over
//!     ordered patch layers, profile name rules)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:27,93-102` (`overlayPaths`
//!     applied strictly in argv order, missing/malformed overlay fails loud)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:96-109,548-657` (`resolveConfigPath`,
//!     `loadOverlayPatches` fail-loud on missing file, `renderConfigDump` composition preview)
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml` & `headless/cordis.patch.yml` &
//!     `sdk-preset/presets/standard.patch.yml` (real bundle patch & agent-preset row layouts)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/overview.txt` & `effects.txt:5-23` (zero direct `std::fs` in library
//!     code; all reads flow through injected `DiskConfigHost` -> `ConfigReader` / `LiveHost`,
//!     Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (parsed YAML entries always start with
//!     `declared_caps = []` and `grants = []`, Invariant #2)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt` (structured errors, explicit bounds)
//!   - `AGENTS.md` §4 Invariants #2–#4, §5, §6
//! - **Own design (`own-design`)**:
//!   - `DiskConfigHost` trait isolates host path anchoring from pure config loading so library
//!     unit tests use `MemoryDiskConfigHost` (zero OS I/O) while the `harnessx` binary injects
//!     `LiveDiskConfigHost` backed exclusively by `harness_caps::LiveHost` (`FsCap`) +
//!     `harness_config::FsCapConfigReader` (zero direct `std::fs` in `harness-cli`).
//!   - Fail-closed CLI overlay semantics: any `PatchWarning` from `apply_entry_patches` (missing
//!     target `id`, non-group insert target, or plugin name mismatch) returns a structured
//!     five-field `HarnessError` instead of silently skipping or falling back to memory defaults.
//!   - `--dump-config` emits a deterministic structural summary (`id`, `name`, `disabled`,
//!     `group`, `provide`, `inject`, `loader_plan`) and omits arbitrary `config:` scalar payloads
//!     so secrets can never leak into config dumps.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use harness_caps::{Cap, CapabilityGate, LiveHost, SimHost};
use harness_config::{
    apply_entry_patches, expand_includes, extract_agent_presets, load_and_expand,
    parse_patches_yaml, to_entry_group, to_preset_definition, ConfigEntry, ConfigReader,
    FsCapConfigReader, MemoryConfigReader, PatchOp, YamlLimits,
};
use harness_cordis::{
    AgentPresetRegistry, AgentPresetRegistryConfig, Context, Disposable, Inject, Loader,
    PresetDefinition, PresetEntryRow, PresetValue,
};
use harness_types::{ErrorCode, HarnessError, SafePath};

/// Host-edge abstraction opening a CLI `--config` or `--patch` path into a confined
/// [`ConfigReader`] and [`SafePath`] without any direct `std::fs` inside `harness-cli` library
/// code (Invariant #3).
pub trait DiskConfigHost: Send + Sync {
    /// Open `raw_path` (from `--config` or `--patch`) as a [`ConfigReader`] anchored at its base
    /// directory plus the [`SafePath`] of the target file inside that reader.
    fn open_config_file(
        &self,
        raw_path: &str,
    ) -> Result<(Arc<dyn ConfigReader>, SafePath), HarnessError>;

    /// Optional OS working directory for resolving `--workspace <dir>` when running with a live
    /// host (`None` for purely in-memory test hosts).
    fn base_dir(&self) -> Option<&Path> {
        None
    }
}

/// Host-edge [`DiskConfigHost`] backed exclusively by [`LiveHost`] (`FsCap`) and
/// [`FsCapConfigReader`] (zero direct `std::fs` calls in `harness-cli`).
#[derive(Debug, Clone)]
pub struct LiveDiskConfigHost {
    base_dir: PathBuf,
}

impl LiveDiskConfigHost {
    /// Construct a [`LiveDiskConfigHost`] anchored at `base_dir` (supplied by `main.rs`).
    pub fn new(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }
}

impl DiskConfigHost for LiveDiskConfigHost {
    fn open_config_file(
        &self,
        raw_path: &str,
    ) -> Result<(Arc<dyn ConfigReader>, SafePath), HarnessError> {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "non-empty config file path without NUL bytes",
                format!("invalid config path {raw_path:?}"),
                "harness-cli::config_wiring::LiveDiskConfigHost::open_config_file (upstream: packages/boot/app-boot/src/index.ts:96)",
                "pass a valid path to an existing cordis.yml or cordis.patch.yml file",
            ));
        }

        // Case 1: workspace-relative SafePath inside `self.base_dir` (preserves base_dir root for
        // relative `cordis:include` traversal).
        let path_obj = Path::new(trimmed);
        if !path_obj.is_absolute() {
            if let Ok(safe) = SafePath::new(trimmed) {
                let live = LiveHost::with_host_grants(&self.base_dir, [Cap::Fs])?;
                return Ok((Arc::new(FsCapConfigReader::new(live)), safe));
            }
        }

        // Case 2: absolute CLI path or relative path anchored outside `self.base_dir` (explicitly
        // named on argv by the caller, mirroring `resolve(cwd, configPath)` in `app-boot/src/index.ts:104`).
        // Confine `LiveHost` to the file's parent directory so nested `cordis:include` references
        // remain strictly SafePath-confined within that config directory.
        let full = if path_obj.is_absolute() {
            path_obj.to_path_buf()
        } else {
            self.base_dir.join(path_obj)
        };
        let Some(file_name) = full.file_name().and_then(|s| s.to_str()) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "file path ending in a valid UTF-8 filename",
                format!("config path `{trimmed}` has no filename component"),
                "harness-cli::config_wiring::LiveDiskConfigHost::open_config_file",
                "pass a path pointing to a YAML file, not a bare directory",
            ));
        };
        let Some(parent) = full.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "file path with an accessible parent directory",
                format!("config path `{trimmed}` has no parent directory"),
                "harness-cli::config_wiring::LiveDiskConfigHost::open_config_file",
                "pass a valid file path such as `./cordis.yml` or `/path/to/cordis.yml`",
            ));
        };
        let safe_file = SafePath::new(file_name)?;
        let live = LiveHost::with_host_grants(parent, [Cap::Fs]).map_err(|err| {
            HarnessError::new(
                ErrorCode::NotFound,
                format!("existing readable config directory for `{trimmed}`"),
                format!("cannot open config path `{trimmed}`: {}", err.found),
                "harness-cli::config_wiring::LiveDiskConfigHost::open_config_file (upstream: packages/boot/app-boot/src/index.ts:552)",
                "check that the `--config` / `--patch` file path exists and is readable",
            )
        })?;
        Ok((Arc::new(FsCapConfigReader::new(live)), safe_file))
    }

    fn base_dir(&self) -> Option<&Path> {
        Some(&self.base_dir)
    }
}

/// Deterministic in-memory [`DiskConfigHost`] backed by [`MemoryConfigReader`] for unit tests
/// (zero OS filesystem I/O, Invariant #3).
#[derive(Debug, Clone, Default)]
pub struct MemoryDiskConfigHost {
    reader: MemoryConfigReader,
}

impl MemoryDiskConfigHost {
    /// Construct an empty in-memory disk config host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a virtual YAML file at a workspace-relative `path`.
    pub fn with_file(
        mut self,
        path: impl AsRef<str>,
        content: impl Into<String>,
    ) -> Result<Self, HarnessError> {
        self.reader = self.reader.with_file(path, content)?;
        Ok(self)
    }
}

impl DiskConfigHost for MemoryDiskConfigHost {
    fn open_config_file(
        &self,
        raw_path: &str,
    ) -> Result<(Arc<dyn ConfigReader>, SafePath), HarnessError> {
        let safe = SafePath::new(raw_path)?;
        Ok((Arc::new(self.reader.clone()), safe))
    }
}

/// Validated result of loading `--config` and/or `--patch` files from disk, composing patch
/// layers in argv order, expanding `cordis:include`, bridging to `harness-cordis`, and verifying
/// topological ordering via M1-001 `Loader::plan`.
#[derive(Debug, Clone)]
pub struct ComposedDiskConfig {
    /// `--config` source path (or `None` for patches-only invocation).
    pub config_source: Option<String>,
    /// `--patch` overlay paths in exact argv order.
    pub patch_sources: Vec<String>,
    /// Effective composed entry list after `cordis:include` expansion and patch overlays.
    pub entries: Vec<ConfigEntry>,
    /// Any `@deepseek-ai/dsh-agent-preset` definitions extracted from `entries`.
    pub agent_presets: Vec<PresetDefinition>,
    /// Effective selected preset definition ready for `AgentPresetRegistry` / `run_headless`.
    pub selected_preset: PresetDefinition,
    /// Deterministic topological mount order computed by M1-001 `Loader::plan`.
    pub mount_plan: Vec<String>,
}

impl ComposedDiskConfig {
    /// Build an [`AgentPresetRegistry`] populated with this composed configuration's presets.
    ///
    /// Callers MUST explicitly dispose the returned [`Disposable`] handles per Invariant #4.
    pub fn build_registry(&self) -> Result<(AgentPresetRegistry, Vec<Disposable>), HarnessError> {
        let registry = AgentPresetRegistry::new(
            AgentPresetRegistryConfig::new().with_default(self.selected_preset.id.clone()),
        );
        let mut disps = Vec::new();
        if self.agent_presets.is_empty() {
            disps.push(registry.register(self.selected_preset.clone())?);
        } else {
            for preset in &self.agent_presets {
                disps.push(registry.register(preset.clone())?);
            }
        }
        Ok((registry, disps))
    }

    /// Render a deterministic, strictly secret-free summary of the composed configuration for
    /// `--dump-config` (entry ids, order, disabled status, group hierarchy, and `Loader::plan`).
    ///
    /// Arbitrary `entry.config` scalar values are intentionally NEVER emitted so secrets cannot
    /// leak through config dumps.
    pub fn render_dump(&self) -> String {
        let mut lines = Vec::new();
        lines.push(format!(
            "config_source: {}",
            self.config_source.as_deref().unwrap_or("(patches-only)")
        ));
        lines.push(format!("patches: [{}]", self.patch_sources.join(", ")));
        lines.push(format!("entries: {}", self.entries.len()));
        render_entries_summary(&self.entries, 2, &mut lines);
        if !self.agent_presets.is_empty() {
            let ids: Vec<&str> = self.agent_presets.iter().map(|p| p.id.as_str()).collect();
            lines.push(format!("agent_presets: [{}]", ids.join(", ")));
        }
        lines.push(format!("selected_preset: {}", self.selected_preset.id));
        lines.push(format!("loader_plan: [{}]", self.mount_plan.join(", ")));
        lines.join("\n")
    }
}

/// Load `--config` and/or `--patch` files via `config_host`, compose patch layers strictly in
/// argv order, expand `cordis:include`, fail-closed on any unmatched patch target or YAML/cycle
/// error, bridge into `harness-cordis`, and verify topological ordering with `Loader::plan`.
pub fn load_and_compose_disk_config(
    config_path: Option<&str>,
    patch_paths: &[String],
    profile: Option<&str>,
    config_host: &dyn DiskConfigHost,
) -> Result<ComposedDiskConfig, HarnessError> {
    let limits = YamlLimits::default();

    // 1. Load & expand root `--config` (if supplied), or start from empty base `[]`
    //    (matching DSH `composeEntries(layers)` in `profile.ts:841-855`).
    let mut include_anchor: Option<(Arc<dyn ConfigReader>, SafePath)> = None;
    let base_entries = if let Some(cfg_path) = config_path {
        let (reader, safe_path) = config_host.open_config_file(cfg_path)?;
        let entries = load_and_expand(&safe_path, reader.as_ref(), limits)?;
        include_anchor = Some((reader, safe_path));
        entries
    } else {
        Vec::new()
    };

    // 2. Read & parse each `--patch` file strictly in argv order (`profile-context.ts:27`).
    let mut patch_layers: Vec<Vec<PatchOp>> = Vec::with_capacity(patch_paths.len());
    for patch_path in patch_paths {
        let (reader, safe_path) = config_host.open_config_file(patch_path)?;
        let raw_yaml = reader.read_config(&safe_path)?;
        let ops = parse_patches_yaml(patch_path, &raw_yaml, limits)?;
        if include_anchor.is_none() {
            include_anchor = Some((reader, safe_path));
        }
        patch_layers.push(ops);
    }

    // 3. Apply all overlay layers in order and fail-closed on ANY unmatched target / mismatch.
    let composed = apply_entry_patches(&base_entries, &patch_layers);
    if let Some(first_warn) = composed.warnings.first() {
        let layer_label = patch_paths
            .get(first_warn.layer_index)
            .map(String::as_str)
            .unwrap_or("<patch>");
        let code = if first_warn.message.contains("not found") {
            ErrorCode::NotFound
        } else {
            ErrorCode::InvalidInput
        };
        let extra = if composed.warnings.len() > 1 {
            format!(" (+{} more patch warning(s))", composed.warnings.len() - 1)
        } else {
            String::new()
        };
        return Err(HarnessError::new(
            code,
            "every `--patch` target id to match an existing entry (and group for group inserts)",
            format!(
                "patch `{layer_label}` op #{}: {}{extra}",
                first_warn.patch_index, first_warn.message
            ),
            "harness-cli::config_wiring::load_and_compose_disk_config (upstream: packages/boot/app-boot/src/profile-context.ts:27)",
            "check that the target `id` is defined in `--config` or an earlier `--patch` layer",
        ));
    }

    // 4. Expand any `cordis:include` entries inserted by `--patch` layers (detects cycles and
    //    path escapes inside patch-inserted includes as well).
    let entries = if has_active_include(&composed.entries) {
        let (anchor_reader, anchor_path) = include_anchor.ok_or_else(|| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "config anchor reader for patch-inserted cordis:include",
                "no config reader available to expand cordis:include",
                "harness-cli::config_wiring::load_and_compose_disk_config",
                "supply `--config` or `--patch` through a valid DiskConfigHost",
            )
        })?;
        expand_includes(composed.entries, &anchor_path, anchor_reader.as_ref(), limits)?
    } else {
        composed.entries
    };

    // 5. Bridge to `harness-cordis` and validate root topological DAG via M1-001 `Loader::plan`.
    let root_group = to_entry_group(&entries)?;
    let root_ctx = Context::root_with_host(
        Arc::new(SimHost::new(0)),
        CapabilityGate::deny_all("disk-config-plan"),
    );
    let root_plan = Loader::with_root(root_ctx, root_group).plan()?;

    // 6. Extract any `@deepseek-ai/dsh-agent-preset` definitions and validate the selected preset.
    let agent_presets = extract_agent_presets(&entries)?;
    let (selected_preset, mount_plan) = if !agent_presets.is_empty() {
        let mut reg_cfg = AgentPresetRegistryConfig::new();
        if let Some(explicit_default) = find_registry_default_preset(&entries) {
            reg_cfg = reg_cfg.with_default(explicit_default);
        }
        let registry = AgentPresetRegistry::new(reg_cfg);
        let mut temp_disps = Vec::with_capacity(agent_presets.len());
        for preset in &agent_presets {
            match registry.register(preset.clone()) {
                Ok(d) => temp_disps.push(d),
                Err(err) => {
                    dispose_all(temp_disps);
                    return Err(err);
                }
            }
        }
        // When no `--profile` and no explicit `agent-preset-registry.config.default` were given,
        // select the lowest-order usable preset deterministically (`registry.list()` is sorted by
        // `(order, id)`).
        let fallback_id: Option<String> = if profile.is_none() && registry.default_id().is_none() {
            registry
                .list()
                .into_iter()
                .find(|row| row.broken.is_none())
                .map(|row| row.id)
        } else {
            None
        };
        let requested = profile.or(fallback_id.as_deref());
        let selected = match registry.select_definition(requested) {
            Ok(def) => def,
            Err(err) => {
                dispose_all(temp_disps);
                return Err(err);
            }
        };
        let plan_ctx = Context::root_with_host(
            Arc::new(SimHost::new(0)),
            CapabilityGate::deny_all("disk-preset-plan"),
        );
        let plan = match registry.plan(Some(&selected.id), plan_ctx) {
            Ok(p) => p,
            Err(err) => {
                dispose_all(temp_disps);
                return Err(err);
            }
        };
        dispose_all(temp_disps);
        (selected, plan)
    } else {
        let preset_id = profile.unwrap_or("config");
        let preset_def = to_preset_definition(preset_id, &entries);
        (preset_def, root_plan)
    };

    Ok(ComposedDiskConfig {
        config_source: config_path.map(str::to_owned),
        patch_sources: patch_paths.to_vec(),
        entries,
        agent_presets,
        selected_preset,
        mount_plan,
    })
}

/// Render the deterministic secret-free `--dump-config` summary for the built-in default preset
/// when neither `--config` nor `--patch` was passed.
pub fn render_default_config_dump(profile: Option<&str>) -> Result<String, HarnessError> {
    let preset = builtin_default_preset();
    let registry = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("default"));
    let disp = registry.register(preset.clone())?;
    let selected = match registry.select_definition(profile) {
        Ok(def) => def,
        Err(err) => {
            let _ = disp.dispose();
            return Err(err);
        }
    };
    let ctx = Context::root_with_host(
        Arc::new(SimHost::new(0)),
        CapabilityGate::deny_all("default-dump-plan"),
    );
    let plan = match registry.plan(Some(&selected.id), ctx) {
        Ok(p) => p,
        Err(err) => {
            let _ = disp.dispose();
            return Err(err);
        }
    };
    let _ = disp.dispose();

    let entries = preset_value_to_config_entries(&selected.plugins);

    let composed = ComposedDiskConfig {
        config_source: Some("(builtin-default)".to_owned()),
        patch_sources: Vec::new(),
        entries,
        agent_presets: Vec::new(),
        selected_preset: selected,
        mount_plan: plan,
    };
    Ok(composed.render_dump())
}

/// Built-in default preset shared by M1 offline demo and default `--dump-config`.
pub(crate) fn builtin_default_preset() -> PresetDefinition {
    PresetDefinition::new(
        "default",
        [
            PresetEntryRow::new("harness-agent")
                .with_id("agent")
                .with_inject(Inject::empty().require("llm").require("tools")),
            PresetEntryRow::new("harness-tools")
                .with_id("tools")
                .with_provide(["tools"])
                .with_inject(Inject::empty().require("llm")),
            PresetEntryRow::new("harness-llm")
                .with_id("llm")
                .with_provide(["llm"]),
        ],
    )
    .with_name("Default Offline Demo")
    .with_description("Deterministic MockProvider P0 spine demo preset")
    .with_order(1)
}

fn find_registry_default_preset(entries: &[ConfigEntry]) -> Option<String> {
    entries.iter().rev().find_map(|entry| {
        if !entry.disabled && entry.name == "@deepseek-ai/dsh-agent-preset-registry" {
            entry
                .config
                .as_ref()
                .and_then(|c| c.as_map())
                .and_then(|m| m.get("default"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_owned)
        } else {
            None
        }
    })
}

fn has_active_include(entries: &[ConfigEntry]) -> bool {
    entries.iter().any(|e| {
        (!e.disabled
            && (e.name == "cordis:include" || e.name == "@deepseek-ai/cordis-plugin-include"))
            || e.children.as_deref().is_some_and(has_active_include)
    })
}

fn render_entries_summary(entries: &[ConfigEntry], indent: usize, lines: &mut Vec<String>) {
    let pad = " ".repeat(indent);
    for (idx, entry) in entries.iter().enumerate() {
        let id_str = entry.id.as_deref().unwrap_or("(anon)");
        let mut parts = vec![
            format!("{pad}[{idx}] id={id_str}"),
            format!("name={}", entry.name),
            format!("disabled={}", entry.disabled),
            format!("group={}", entry.group),
        ];
        if !entry.provide.is_empty() {
            parts.push(format!("provide=[{}]", entry.provide.join(",")));
        }
        let reqs: Vec<&str> = entry.inject.names().collect();
        if !reqs.is_empty() {
            parts.push(format!("inject=[{}]", reqs.join(",")));
        }
        lines.push(parts.join(" "));
        if let Some(children) = &entry.children {
            render_entries_summary(children, indent + 2, lines);
        }
    }
}

fn preset_value_to_config_entries(value: &PresetValue) -> Vec<ConfigEntry> {
    let PresetValue::List(items) = value else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| match item {
            PresetValue::Row(row) => Some(ConfigEntry {
                id: row.id.clone(),
                name: row.name.clone(),
                disabled: row.disabled,
                group: row.group,
                config: None,
                children: row
                    .config
                    .as_deref()
                    .map(preset_value_to_config_entries),
                inject: row.inject.clone(),
                provide: row.provide.clone(),
            }),
            _ => None,
        })
        .collect()
}

fn dispose_all(disposables: Vec<Disposable>) {
    for d in disposables {
        let _ = d.dispose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composes_cordis_yml_include_and_ordered_patches_and_redacts_dump_config() {
        let secret = "sk-should-never-appear-in-dump-99887766";
        let host = MemoryDiskConfigHost::new()
            .with_file(
                "base/core.yml",
                format!(
                    r#"
- id: llm
  name: '@deepseek-ai/dsh-llm'
  provide: [llm]
  config:
    apiKey: '{secret}'
- id: tools
  name: '@deepseek-ai/dsh-tools'
  provide: [tools]
  inject: [llm]
  disabled: true
"#
                ),
            )
            .unwrap()
            .with_file(
                "cordis.yml",
                r#"
- id: inc-core
  name: cordis:include
  config:
    path: base/core.yml
- id: agent
  name: '@deepseek-ai/dsh-agent'
  inject: [llm, tools]
"#,
            )
            .unwrap()
            .with_file(
                "patch1.yml",
                r#"
- id: tools
  disabled: false
- insert:
    - id: telemetry
      name: '@deepseek-ai/dsh-telemetry'
      disabled: false
"#,
            )
            .unwrap()
            .with_file(
                "patch2.yml",
                r#"
- id: telemetry
  disabled: true
"#,
            )
            .unwrap();

        let composed = load_and_compose_disk_config(
            Some("cordis.yml"),
            &["patch1.yml".to_owned(), "patch2.yml".to_owned()],
            None,
            &host,
        )
        .unwrap();

        assert_eq!(composed.mount_plan, vec!["llm", "tools", "agent"]);
        let telemetry = composed
            .entries
            .iter()
            .find(|e| e.id.as_deref() == Some("telemetry"))
            .unwrap();
        assert!(telemetry.disabled, "later patch2 must override patch1");

        let dump = composed.render_dump();
        assert!(dump.contains("config_source: cordis.yml"));
        assert!(dump.contains("patches: [patch1.yml, patch2.yml]"));
        assert!(dump.contains("id=llm"));
        assert!(dump.contains("id=tools name=@deepseek-ai/dsh-tools disabled=false"));
        assert!(dump.contains("id=telemetry name=@deepseek-ai/dsh-telemetry disabled=true"));
        assert!(dump.contains("loader_plan: [llm, tools, agent]"));
        // Secrets in config payload MUST NEVER appear in dump output.
        assert!(!dump.contains(secret));
        assert!(!dump.contains("99887766"));

        let (reg, disps) = composed.build_registry().unwrap();
        assert_eq!(reg.default_id().as_deref(), Some("config"));
        dispose_all(disps);
    }

    #[test]
    fn extracts_agent_presets_and_respects_profile_selection() {
        let host = MemoryDiskConfigHost::new()
            .with_file("root.yml", "[]\n")
            .unwrap()
            .with_file(
                "presets.patch.yml",
                r#"
- insert:
    - id: preset-fast
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: fast
        order: 2
        plugins:
          - id: llm
            name: '@deepseek-ai/dsh-llm'
            provide: [llm]
          - id: runner
            name: '@deepseek-ai/dsh-runner'
            inject: [llm]
    - id: preset-std
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: standard
        order: 1
        plugins:
          - id: llm
            name: '@deepseek-ai/dsh-llm'
            provide: [llm]
          - id: tools
            name: '@deepseek-ai/dsh-tools'
            provide: [tools]
            inject: [llm]
          - id: agent
            name: '@deepseek-ai/dsh-agent'
            inject: [llm, tools]
"#,
            )
            .unwrap();

        let composed_default = load_and_compose_disk_config(
            Some("root.yml"),
            &["presets.patch.yml".to_owned()],
            None,
            &host,
        )
        .unwrap();
        assert_eq!(composed_default.selected_preset.id, "standard");
        assert_eq!(composed_default.mount_plan, vec!["llm", "tools", "agent"]);

        let composed_fast = load_and_compose_disk_config(
            Some("root.yml"),
            &["presets.patch.yml".to_owned()],
            Some("fast"),
            &host,
        )
        .unwrap();
        assert_eq!(composed_fast.selected_preset.id, "fast");
        assert_eq!(composed_fast.mount_plan, vec!["llm", "runner"]);

        let missing_profile = load_and_compose_disk_config(
            Some("root.yml"),
            &["presets.patch.yml".to_owned()],
            Some("does-not-exist"),
            &host,
        )
        .unwrap_err();
        assert_eq!(missing_profile.code, ErrorCode::NotFound);
    }

    #[test]
    fn fail_closed_on_missing_file_malformed_yaml_js_tag_missing_patch_id_and_include_cycle() {
        // 1. Missing --config file
        let empty = MemoryDiskConfigHost::new();
        let err_missing_cfg =
            load_and_compose_disk_config(Some("missing.yml"), &[], None, &empty).unwrap_err();
        assert_eq!(err_missing_cfg.code, ErrorCode::NotFound);

        // 2. Missing --patch file
        let only_cfg = MemoryDiskConfigHost::new()
            .with_file("cordis.yml", "- id: llm\n  name: llm\n")
            .unwrap();
        let err_missing_patch = load_and_compose_disk_config(
            Some("cordis.yml"),
            &["missing.patch.yml".to_owned()],
            None,
            &only_cfg,
        )
        .unwrap_err();
        assert_eq!(err_missing_patch.code, ErrorCode::NotFound);

        // 3. Malformed YAML
        let bad_yaml = MemoryDiskConfigHost::new()
            .with_file("broken.yml", "- id: [unclosed\n")
            .unwrap();
        let err_yaml =
            load_and_compose_disk_config(Some("broken.yml"), &[], None, &bad_yaml).unwrap_err();
        assert_eq!(err_yaml.code, ErrorCode::SerializationError);

        // 4. `!!js` expression tag rejected fail-closed
        let js_host = MemoryDiskConfigHost::new()
            .with_file(
                "js.yml",
                "- id: hmr\n  name: dsh-hmr\n  disabled: !!js \"!ctx.get('profileContext')\"\n",
            )
            .unwrap();
        let err_js =
            load_and_compose_disk_config(Some("js.yml"), &[], None, &js_host).unwrap_err();
        assert_eq!(err_js.code, ErrorCode::InvalidInput);
        assert!(err_js.found.contains("!!js"));

        // 5. Patch referencing non-existent id fails closed (no silent skip or fallback!)
        let missing_id_host = MemoryDiskConfigHost::new()
            .with_file("cordis.yml", "- id: llm\n  name: llm\n")
            .unwrap()
            .with_file("bad.patch.yml", "- id: ghost-entry\n  disabled: true\n")
            .unwrap();
        let err_patch_id = load_and_compose_disk_config(
            Some("cordis.yml"),
            &["bad.patch.yml".to_owned()],
            None,
            &missing_id_host,
        )
        .unwrap_err();
        assert_eq!(err_patch_id.code, ErrorCode::NotFound);
        assert!(err_patch_id.found.contains("ghost-entry"));

        // 6. Circular `cordis:include` fails closed
        let cyclic_inc = MemoryDiskConfigHost::new()
            .with_file(
                "a.yml",
                "- name: cordis:include\n  config:\n    path: b.yml\n",
            )
            .unwrap()
            .with_file(
                "b.yml",
                "- name: cordis:include\n  config:\n    path: a.yml\n",
            )
            .unwrap();
        let err_cycle =
            load_and_compose_disk_config(Some("a.yml"), &[], None, &cyclic_inc).unwrap_err();
        assert_eq!(err_cycle.code, ErrorCode::InvalidInput);
        assert!(err_cycle.found.contains("a.yml -> b.yml -> a.yml"));

        // 7. Cyclic `inject` dependency rejected by Loader::plan
        let cyclic_dep = MemoryDiskConfigHost::new()
            .with_file(
                "dep-cycle.yml",
                "- id: a\n  name: pa\n  provide: [sa]\n  inject: [sb]\n- id: b\n  name: pb\n  provide: [sb]\n  inject: [sa]\n",
            )
            .unwrap();
        let err_dep =
            load_and_compose_disk_config(Some("dep-cycle.yml"), &[], None, &cyclic_dep)
                .unwrap_err();
        assert_eq!(err_dep.code, ErrorCode::InvalidInput);
        assert!(err_dep.found.contains("cyclic"));
    }
}
