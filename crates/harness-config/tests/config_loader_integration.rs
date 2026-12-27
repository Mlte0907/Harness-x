//! Integration tests for `harness-config` (`M1.5-002`):
//! - Real verbatim excerpts from `upstream/dsh/packages/bundle/base/cordis.patch.yml` and
//!   `upstream/dsh/packages/bundle/headless/cordis.patch.yml`
//! - Multi-layer patch composition (id override, disabled toggle, nested group insert, last-write-wins)
//! - `cordis:include` expansion via injected reader + circular include rejection
//! - Explicit `!!js` expression rejection with five-field structured `HarnessError`
//! - Input safety limits: >1 MiB, depth > 64, alias bomb / fan-out rejection
//! - End-to-end bridge into `AgentPresetRegistry` and M1-001 `Loader::plan` topological validation

use std::sync::Arc;

use harness_caps::{CapabilityGate, FsCap, SimHost};
use harness_config::{
    apply_entry_patches, extract_agent_presets, load_and_expand, parse_entries_yaml,
    parse_patches_yaml, parse_yaml_bounded, to_entry_group, to_preset_definition,
    FsCapConfigReader, MemoryConfigReader, YamlLimits,
};
use harness_cordis::{AgentPresetRegistry, AgentPresetRegistryConfig, Context, Loader};
use harness_types::{ErrorCode, SafePath};

/// Verbatim static excerpt copied from:
/// `upstream/dsh/packages/bundle/base/cordis.patch.yml` (dsh-v0.4.0-rc.1 @ a27af8b2)
/// Lines: 14-18, 34-43, 98-105, 192-194, 520-528, 540-544.
const DSH_BASE_STATIC_EXCERPT: &str = r#"
- insert:
    - id: tool-plugin-manager
      name: '@deepseek-ai/dsh-plugin-manager/tools'
      disabled: true

    - id: llm
      name: '@deepseek-ai/dsh-llm'
      provide: [llm]

    - id: session
      name: '@deepseek-ai/dsh-session-store'
      provide: [session]

    - id: agent
      name: '@deepseek-ai/dsh-agent'
      inject: [llm, session]
      provide: [agent]

    - id: agent-default-model
      name: '@deepseek-ai/dsh-agent-default-model'
      config:
        provider: deepseek-official
        model: deepseek-flash

    - id: agent-preset-registry
      name: '@deepseek-ai/dsh-agent-preset-registry'
      disabled: true

    - id: tools
      name: '@deepseek-ai/dsh-tools'
      provide: [tools]

    - id: tool-registry-native
      name: '@deepseek-ai/dsh-tool-registry-native'
      inject: [tools]

    - id: tool-registry-ptc
      name: '@deepseek-ai/dsh-tool-registry-ptc'
      disabled: true

    - id: agent-loop
      name: '@deepseek-ai/dsh-agent-loop'
      inject: [agent, tools]
"#;

/// Verbatim static overlay excerpt adapted from:
/// `upstream/dsh/packages/bundle/headless/cordis.patch.yml` (dsh-v0.4.0-rc.1 @ a27af8b2)
/// Lines: 14-21 (enabling `agent-preset-registry`, inserting `headless-startup` and overriding
/// `agent-default-model`).
const DSH_HEADLESS_OVERLAY_EXCERPT: &str = r#"
- id: agent-preset-registry
  disabled: false

- insert:
    - id: headless-startup
      name: '@deepseek-ai/dsh-headless/startup'
      provide: [headlessStartup]

    - id: headless-runner
      name: '@deepseek-ai/dsh-headless'
      inject: [headlessStartup, agent]

- id: agent-default-model
  config:
    provider: deepseek-official
    model: deepseek-reasoner
"#;

/// User profile patch overriding headless overlay (`disabled: true` on `tool-registry-native`
/// and enabling `tool-registry-ptc`).
const USER_PATCH_LAYER: &str = r#"
- id: tool-registry-native
  disabled: true

- id: tool-registry-ptc
  disabled: false
  inject: [tools]
"#;

/// Verbatim excerpt containing `!!js` copied from:
/// `upstream/dsh/packages/bundle/base/cordis.patch.yml:19-32` (dsh-v0.4.0-rc.1 @ a27af8b2).
const DSH_BASE_JS_EXPR_EXCERPT: &str = r#"
- insert:
    - id: plugin-manager
      name: '@deepseek-ai/dsh-plugin-manager'
      disabled: !!js "!ctx.get('profileContext')"
"#;

#[test]
fn real_dsh_base_and_overlay_patches_compose_and_plan_with_m1_loader() {
    let base_patches =
        parse_patches_yaml("bundle/base/cordis.patch.yml", DSH_BASE_STATIC_EXCERPT, YamlLimits::default())
            .unwrap();
    let overlay_patches = parse_patches_yaml(
        "bundle/headless/cordis.patch.yml",
        DSH_HEADLESS_OVERLAY_EXCERPT,
        YamlLimits::default(),
    )
    .unwrap();
    let user_patches =
        parse_patches_yaml("profile/cordis.patch.yml", USER_PATCH_LAYER, YamlLimits::default())
            .unwrap();

    let composed = apply_entry_patches(&[], &[base_patches, overlay_patches, user_patches]);
    assert!(composed.warnings.is_empty());

    // Verify patch overrides took effect deterministically.
    let find = |id: &str| {
        composed
            .entries
            .iter()
            .find(|e| e.id.as_deref() == Some(id))
            .unwrap()
    };
    assert!(!find("agent-preset-registry").disabled);
    assert!(find("tool-registry-native").disabled);
    assert!(!find("tool-registry-ptc").disabled);
    assert_eq!(
        find("agent-default-model")
            .config
            .as_ref()
            .unwrap()
            .as_map()
            .unwrap()
            .get("model")
            .and_then(|v| v.as_str()),
        Some("deepseek-reasoner")
    );

    // Bridge into `AgentPresetRegistry` + M1-001 `Loader::plan`!
    let preset_def = to_preset_definition("headless-composed", &composed.entries)
        .with_name("Headless Composed")
        .with_order(1);
    let registry = AgentPresetRegistry::new(
        AgentPresetRegistryConfig::new().with_default("headless-composed"),
    );
    let _disp = registry.register(preset_def).unwrap();

    let ctx = Context::root_with_host(
        Arc::new(SimHost::new(0)),
        CapabilityGate::deny_all("config-test"),
    );
    let plan = registry.plan(None, ctx).unwrap();

    // Disabled entries must be absent from topological mount plan.
    assert!(!plan.contains(&"tool-plugin-manager".to_owned()));
    assert!(!plan.contains(&"tool-registry-native".to_owned()));
    assert!(plan.contains(&"tool-registry-ptc".to_owned()));

    // Providers MUST strictly precede dependents in M1-001 Loader::plan.
    let pos = |id: &str| plan.iter().position(|x| x == id).unwrap();
    assert!(pos("llm") < pos("agent"));
    assert!(pos("session") < pos("agent"));
    assert!(pos("agent") < pos("agent-loop"));
    assert!(pos("tools") < pos("agent-loop"));
    assert!(pos("tools") < pos("tool-registry-ptc"));
    assert!(pos("headless-startup") < pos("headless-runner"));
    assert!(pos("agent") < pos("headless-runner"));
}

#[test]
fn js_expression_tag_from_dsh_base_is_explicitly_rejected_with_structured_error() {
    let err = parse_patches_yaml(
        "bundle/base/cordis.patch.yml",
        DSH_BASE_JS_EXPR_EXCERPT,
        YamlLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.found.contains("!!js"));
    assert!(err.location.contains("bundle/base/cordis.patch.yml"));
    assert!(!err.fix_hint.is_empty());
}

#[test]
fn cordis_include_expands_via_injected_fscap_and_rejects_cycles() {
    let sim = Arc::new(SimHost::new(0));
    let root_path = SafePath::new("profiles/root.cordis.yml").unwrap();
    let base_path = SafePath::new("profiles/sub/base.cordis.yml").unwrap();

    sim.write_string(
        &base_path,
        r#"
- id: llm
  name: '@deepseek-ai/dsh-llm'
  provide: [llm]
- id: tools
  name: '@deepseek-ai/dsh-tools'
  provide: [tools]
  disabled: true
"#,
    )
    .unwrap();

    sim.write_string(
        &root_path,
        r#"
- id: inc-base
  name: cordis:include
  config:
    path: sub/base.cordis.yml
    patches:
      - id: tools
        disabled: false
- id: agent
  name: '@deepseek-ai/dsh-agent'
  inject: [llm, tools]
"#,
    )
    .unwrap();

    let reader = FsCapConfigReader::new(Arc::clone(&sim));
    let entries = load_and_expand(&root_path, &reader, YamlLimits::default()).unwrap();
    let group = to_entry_group(&entries).unwrap();
    let ctx = Context::root_with_host(sim, CapabilityGate::deny_all("include-test"));
    let plan = Loader::with_root(ctx, group).plan().unwrap();
    assert_eq!(plan, vec!["llm", "tools", "agent"]);

    // Circular include `a.yml -> b.yml -> a.yml` MUST fail with structured InvalidInput error.
    let cyclic_reader = MemoryConfigReader::new()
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

    let cycle_err =
        load_and_expand(&SafePath::new("a.yml").unwrap(), &cyclic_reader, YamlLimits::default())
            .unwrap_err();
    assert_eq!(cycle_err.code, ErrorCode::InvalidInput);
    assert!(cycle_err.found.contains("a.yml -> b.yml -> a.yml"));

    // Path traversal inside `cordis:include` MUST fail with InvalidPath.
    let escape_reader = MemoryConfigReader::new()
        .with_file(
            "sub/entry.yml",
            "- name: cordis:include\n  config:\n    path: ../../etc/passwd\n",
        )
        .unwrap();
    let esc_err = load_and_expand(
        &SafePath::new("sub/entry.yml").unwrap(),
        &escape_reader,
        YamlLimits::default(),
    )
    .unwrap_err();
    assert_eq!(esc_err.code, ErrorCode::InvalidPath);
}

#[test]
fn yaml_input_limits_reject_oversize_overdepth_and_alias_bombs() {
    // 1. > 1 MiB rejected before parsing.
    let oversized = "a".repeat(1024 * 1024 + 1);
    let size_err =
        parse_yaml_bounded("huge.yml", &oversized, YamlLimits::default()).unwrap_err();
    assert_eq!(size_err.code, ErrorCode::InvalidInput);
    assert!(size_err.expected.contains("1048576"));

    // 2. Nesting depth > 64 rejected.
    let deep = format!("{}{}", "[".repeat(70), "]".repeat(70));
    let depth_err = parse_yaml_bounded("deep.yml", &deep, YamlLimits::default()).unwrap_err();
    assert_eq!(depth_err.code, ErrorCode::InvalidInput);
    assert!(depth_err.found.contains("depth"));

    // 3. Alias fan-out ("billion laughs") rejected by expanded-node cap before OOM!
    let alias_bomb = r#"
a: &a ["x", "x", "x", "x", "x", "x", "x", "x", "x", "x"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]
"#;
    let bomb_err =
        parse_yaml_bounded("bomb.yml", alias_bomb, YamlLimits::default()).unwrap_err();
    assert_eq!(bomb_err.code, ErrorCode::InvalidInput);

    // 4. Unresolved alias rejected.
    let unresolved = "- *missing_anchor\n";
    let unres_err =
        parse_yaml_bounded("unresolved.yml", unresolved, YamlLimits::default()).unwrap_err();
    assert_eq!(unres_err.code, ErrorCode::InvalidInput);
    assert!(unres_err.found.contains("unresolved alias"));
}

#[test]
fn extract_agent_presets_and_nested_group_patch_composition() {
    // Adapted from `upstream/dsh/packages/bundle/sdk-preset/presets/standard.patch.yml` (static subset).
    let preset_patch = r#"
- insert:
    - id: preset-standard
      name: '@deepseek-ai/dsh-agent-preset'
      config:
        id: standard
        order: 1
        plugins:
          - id: llm
            name: '@deepseek-ai/dsh-llm'
            provide: [llm]
          - id: planning
            name: cordis:group
            group: true
            config:
              - id: plan-mode
                name: '@deepseek-ai/dsh-plan-mode'
                inject: [llm]
"#;
    let patches = parse_patches_yaml("standard.patch.yml", preset_patch, YamlLimits::default()).unwrap();
    let composed = apply_entry_patches(&[], &[patches]);
    let presets = extract_agent_presets(&composed.entries).unwrap();
    assert_eq!(presets.len(), 1);
    assert_eq!(presets[0].id, "standard");
    assert_eq!(presets[0].order, Some(1));

    let reg = AgentPresetRegistry::new(AgentPresetRegistryConfig::new().with_default("standard"));
    let _d = reg.register(presets.into_iter().next().unwrap()).unwrap();
    let ctx = Context::root_with_host(
        Arc::new(SimHost::new(0)),
        CapabilityGate::deny_all("preset-test"),
    );
    let plan = reg.plan(None, ctx).unwrap();
    assert_eq!(plan, vec!["llm", "planning:plan-mode"]);

    // Cyclic Inject graph in parsed YAML is caught by M1-001 Loader::plan.
    let cyclic_yaml = r#"
- id: a
  name: plugin-a
  provide: [svc-a]
  inject: [svc-b]
- id: b
  name: plugin-b
  provide: [svc-b]
  inject: [svc-a]
"#;
    let cyclic_entries = parse_entries_yaml("cyclic.yml", cyclic_yaml, YamlLimits::default()).unwrap();
    let group = to_entry_group(&cyclic_entries).unwrap();
    let ctx2 = Context::root_with_host(
        Arc::new(SimHost::new(0)),
        CapabilityGate::deny_all("cycle-test"),
    );
    let err = Loader::with_root(ctx2, group).plan().unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.found.contains("cyclic"));
}

#[test]
fn b3_yaml_chained_alias_depth_bypass_and_pre_clone_node_budget_rejected() {
    // Repro: chained aliases construct expanded nesting depth 82 (> default max_depth=64)
    // while every individual anchor stays well below depth 64 during parsing.
    let nested_10 = |inner: &str| format!("{}{}{}", "[".repeat(10), inner, "]".repeat(10));
    let nested_21 = |inner: &str| format!("{}{}{}", "[".repeat(21), inner, "]".repeat(21));
    let depth_82_yaml = format!(
        "a: &a {}\nb: &b {}\nc: &c {}\nd: &d {}\ne: &e {}\nf: &f {}\ng: {}\n",
        nested_10("1"),
        nested_10("*a"),
        nested_10("*b"),
        nested_10("*c"),
        nested_10("*d"),
        nested_10("*e"),
        nested_21("*f"), // root map (1) + 21 seqs + height(f)=60 => 82 > 64
    );
    let err = parse_yaml_bounded("alias-depth-82.yml", &depth_82_yaml, YamlLimits::default())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert!(err.found.contains("depth"));
    assert!(!err.expected.is_empty());
    assert!(!err.location.is_empty());
    assert!(!err.fix_hint.is_empty());

    // Exact boundary check: depth 64 via alias succeeds; depth 65 via alias fails.
    let nested_n = |n: usize, inner: &str| format!("{}{}{}", "[".repeat(n), inner, "]".repeat(n));
    let depth_64_yaml = format!(
        "a: &a {}\nb: {}\n",
        nested_n(30, "1"),
        nested_n(33, "*a"), // root map (1) + 33 + 30 = 64 <= 64
    );
    assert!(parse_yaml_bounded("alias-depth-64.yml", &depth_64_yaml, YamlLimits::default()).is_ok());

    let depth_65_yaml = format!(
        "a: &a {}\nb: {}\n",
        nested_n(30, "1"),
        nested_n(34, "*a"), // root map (1) + 34 + 30 = 65 > 64
    );
    let err65 =
        parse_yaml_bounded("alias-depth-65.yml", &depth_65_yaml, YamlLimits::default())
            .unwrap_err();
    assert_eq!(err65.code, ErrorCode::InvalidInput);
    assert!(err65.found.contains("depth"));

    // Node budget check rejects over-budget alias before cloning the anchored subtree.
    let items: Vec<&str> = (0..80).map(|_| "\"x\"").collect();
    let pre_clone_yaml = format!("a: &a [{}]\nb: *a\n", items.join(", "));
    let tight = YamlLimits {
        max_expanded_nodes: 120,
        ..YamlLimits::default()
    };
    let budget_err = parse_yaml_bounded("alias-budget.yml", &pre_clone_yaml, tight).unwrap_err();
    assert_eq!(budget_err.code, ErrorCode::InvalidInput);
    assert!(budget_err.found.contains("node expansion exceeded limit"));
}

#[test]
fn b4_cordis_include_diamond_dag_and_entry_budget_rejected() {
    // 1. Diamond DAG exponential blowup: l0 -> 2x l1 -> ... -> 2x l10 (depth 10 <= 16, acyclic,
    //    but 2 + 4 + ... + 1024 = 2046 total includes > MAX_TOTAL_INCLUDES=128).
    let mut diamond = MemoryConfigReader::new();
    for level in 0..10usize {
        let next = format!("l{}.yml", level + 1);
        let body = format!(
            "- name: cordis:include\n  config:\n    path: {next}\n- name: cordis:include\n  config:\n    path: {next}\n"
        );
        diamond = diamond.with_file(format!("l{level}.yml"), body).unwrap();
    }
    diamond = diamond
        .with_file("l10.yml", "- id: leaf\n  name: '@deepseek-ai/leaf'\n")
        .unwrap();

    let diamond_err = load_and_expand(
        &SafePath::new("l0.yml").unwrap(),
        &diamond,
        YamlLimits::default(),
    )
    .unwrap_err();
    assert_eq!(diamond_err.code, ErrorCode::InvalidInput);
    assert!(diamond_err.found.contains("include expansion budget exceeded"));
    assert!(!diamond_err.expected.is_empty());
    assert!(!diamond_err.location.is_empty());
    assert!(!diamond_err.fix_hint.is_empty());

    // 2. Wide entry fan-out exceeding MAX_TOTAL_EXPANDED_ENTRIES (4096) within include count budget.
    let mut wide_leaf = String::new();
    for i in 0..250usize {
        wide_leaf.push_str(&format!("- id: e{i}\n  name: '@deepseek-ai/leaf'\n"));
    }
    let mut root_wide = String::new();
    for _ in 0..20usize {
        root_wide.push_str("- name: cordis:include\n  config:\n    path: wide.yml\n");
    }
    let wide_reader = MemoryConfigReader::new()
        .with_file("root.yml", root_wide)
        .unwrap()
        .with_file("wide.yml", wide_leaf)
        .unwrap();
    let entry_err = load_and_expand(
        &SafePath::new("root.yml").unwrap(),
        &wide_reader,
        YamlLimits::default(),
    )
    .unwrap_err();
    assert_eq!(entry_err.code, ErrorCode::InvalidInput);
    assert!(entry_err.found.contains("expanded entry budget exceeded"));
    assert!(!entry_err.expected.is_empty());
    assert!(!entry_err.location.is_empty());
    assert!(!entry_err.fix_hint.is_empty());

    // 3. Normal small DAG reusing a shared file within budget still succeeds.
    let small_dag = MemoryConfigReader::new()
        .with_file(
            "root.yml",
            "- name: cordis:include\n  config:\n    path: shared.yml\n- name: cordis:include\n  config:\n    path: shared.yml\n",
        )
        .unwrap()
        .with_file("shared.yml", "- name: '@deepseek-ai/shared'\n")
        .unwrap();
    let ok = load_and_expand(
        &SafePath::new("root.yml").unwrap(),
        &small_dag,
        YamlLimits::default(),
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
}
