use std::collections::BTreeMap;
use std::path::PathBuf;

use harness_config::{apply_entry_patches, ConfigEntry, ConfigValue, PatchOp};
use harness_types::{ErrorCode, HarnessError};

use super::*;

fn map_of<const N: usize>(pairs: [(&str, ConfigValue); N]) -> BTreeMap<String, ConfigValue> {
    pairs
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

fn entry_row(id: Option<&str>, name: &str, config: Option<ConfigValue>) -> ConfigEntry {
    let mut entry = ConfigEntry::new(name);
    entry.id = id.map(str::to_owned);
    entry.config = config;
    entry
}

fn group_row(id: Option<&str>, name: &str, children: Vec<ConfigEntry>) -> ConfigEntry {
    let mut entry = ConfigEntry::new(name);
    entry.id = id.map(str::to_owned);
    entry.group = true;
    entry.children = Some(children);
    entry
}

fn insert_root(entries: Vec<ConfigEntry>) -> PatchOp {
    PatchOp::Insert {
        target_group_id: None,
        entries,
    }
}

fn override_cfg(id: &str, expected_name: Option<&str>, config: Option<ConfigValue>) -> PatchOp {
    PatchOp::Override {
        id: id.to_owned(),
        expected_name: expected_name.map(str::to_owned),
        disabled: None,
        group: None,
        config,
        children: None,
        inject: None,
        provide: None,
    }
}

fn override_disabled(id: &str, disabled: bool) -> PatchOp {
    PatchOp::Override {
        id: id.to_owned(),
        expected_name: None,
        disabled: Some(disabled),
        group: None,
        config: None,
        children: None,
        inject: None,
        provide: None,
    }
}

fn sample_profile_input() -> ProfileContextInput {
    ProfileContextInput {
        name: "default".to_owned(),
        runtime_version: Some("0.4.0-rc.1".to_owned()),
        package_manager: None,
        dir: PathBuf::from("/virtual/home/profiles/default"),
        patch_path: PathBuf::from("/virtual/home/profiles/default/cordis.patch.yml"),
        install_anchor: PathBuf::from("/virtual/install/package.json"),
        cwd: PathBuf::from("/virtual/work"),
        home: PathBuf::from("/virtual/home"),
        started_bundles: vec!["@deepseek-ai/dsh-base".to_owned()],
        overlay_paths: vec![PathBuf::from("/virtual/cli/overlay.yml")],
        telemetry_disabled_env: None,
        telemetry_mode_env: None,
    }
}

#[test]
fn cordis_constants_and_descriptor_match_upstream() {
    assert_eq!(CONFIG_EDITOR_SERVICE_NAME, "configEditor");
    assert_eq!(PROFILE_CONTEXT_SERVICE_NAME, "profileContext");
    assert_eq!(CONFIG_EDITOR_INJECT, ["loader", "profileContext"]);
    assert!(CONFIG_EDITOR_DECLARED_CAPS.is_empty());
    assert!(declared_caps().is_empty());
    assert_eq!(CONFIG_EDITOR_DESCRIPTOR.service_name, "configEditor");
    assert_eq!(CONFIG_EDITOR_DESCRIPTOR.inject, &["loader", "profileContext"]);
    assert!(CONFIG_EDITOR_DESCRIPTOR.declared_caps.is_empty());
    assert_eq!(PROFILE_PATCH_FILENAME, "cordis.patch.yml");
}

#[test]
fn profile_context_validates_fields_joins_home_patch_and_redacts_pnpm_env_debug() {
    let mut env = BTreeMap::new();
    env.insert(
        "NPM_TOKEN".to_owned(),
        "SECRET_PNPM_TOKEN_SENTINEL_12345".to_owned(),
    );
    env.insert("COREPACK_HOME".to_owned(), "/virtual/corepack".to_owned());

    let pm = ProfilePnpmInvocation::new(
        "/virtual/bin/pnpm",
        vec!["--reporter".to_owned(), "silent".to_owned()],
        env,
    )
    .expect("valid pnpm invocation");

    let pm_debug = format!("{pm:?}");
    assert!(!pm_debug.contains("SECRET_PNPM_TOKEN_SENTINEL_12345"));
    assert!(!pm_debug.contains("NPM_TOKEN"));
    assert!(pm_debug.contains("env_count: 2"));
    assert_eq!(pm.command(), "/virtual/bin/pnpm");
    assert_eq!(pm.args(), &["--reporter", "silent"]);
    assert_eq!(pm.env().len(), 2);

    let mut input = sample_profile_input();
    input.package_manager = Some(pm);
    input.telemetry_disabled_env = Some("".to_owned());
    input.telemetry_mode_env = Some("FEEDBACK".to_owned());

    let ctx = ProfileContext::new(input).expect("valid profile context");
    assert_eq!(ctx.name(), "default");
    assert_eq!(ctx.runtime_version(), Some("0.4.0-rc.1"));
    assert!(ctx.package_manager().is_some());
    assert_eq!(ctx.dir(), PathBuf::from("/virtual/home/profiles/default"));
    assert_eq!(
        ctx.patch_path(),
        PathBuf::from("/virtual/home/profiles/default/cordis.patch.yml")
    );
    assert_eq!(
        ctx.install_anchor(),
        PathBuf::from("/virtual/install/package.json")
    );
    assert_eq!(ctx.cwd(), PathBuf::from("/virtual/work"));
    assert_eq!(ctx.home(), PathBuf::from("/virtual/home"));
    // Pure path join without touching the filesystem.
    assert_eq!(
        ctx.home_patch_path(),
        PathBuf::from("/virtual/home").join("cordis.patch.yml")
    );
    assert_eq!(ctx.started_bundles(), &["@deepseek-ai/dsh-base"]);
    assert_eq!(
        ctx.overlay_paths(),
        &[PathBuf::from("/virtual/cli/overlay.yml")]
    );
    assert_eq!(ctx.telemetry_disabled_env(), Some(""));
    assert_eq!(ctx.telemetry_mode_env(), Some("FEEDBACK"));

    let ctx_debug = format!("{ctx:?}");
    assert!(!ctx_debug.contains("SECRET_PNPM_TOKEN_SENTINEL_12345"));
    assert!(ctx_debug.contains("env_count: 2"));
}

#[test]
fn profile_context_rejects_empty_required_fields_nul_and_bar_v2_overflows() {
    // Empty name
    let mut bad = sample_profile_input();
    bad.name = "   ".to_owned();
    assert_eq!(
        ProfileContext::new(bad).unwrap_err().code,
        ConfigEditorErrorCode::EmptyField
    );

    // Empty dir
    let mut bad = sample_profile_input();
    bad.dir = PathBuf::new();
    assert_eq!(
        ProfileContext::new(bad).unwrap_err().code,
        ConfigEditorErrorCode::EmptyField
    );

    // Empty patch_path
    let mut bad = sample_profile_input();
    bad.patch_path = PathBuf::new();
    assert_eq!(
        ProfileContext::new(bad).unwrap_err().code,
        ConfigEditorErrorCode::EmptyField
    );

    // Empty home
    let mut bad = sample_profile_input();
    bad.home = PathBuf::from("  ");
    assert_eq!(
        ProfileContext::new(bad).unwrap_err().code,
        ConfigEditorErrorCode::EmptyField
    );

    // NUL byte in name
    let mut bad = sample_profile_input();
    bad.name = "bad\0name".to_owned();
    assert_eq!(
        ProfileContext::new(bad).unwrap_err().code,
        ConfigEditorErrorCode::ContainsNul
    );

    // Oversized pnpm env value error never leaks the secret value, only key name & byte count
    let mut env = BTreeMap::new();
    env.insert(
        "PRIVATE_REGISTRY_AUTH".to_owned(),
        "SECRET_VALUE_MUST_NOT_LEAK_".repeat(4),
    );
    let tight = ProfileContextLimits {
        max_env_value_bytes: 16,
        ..ProfileContextLimits::default()
    };
    let err = ProfilePnpmInvocation::new_with_limits("pnpm", vec![], env, tight).unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::InputTooLarge);
    let rendered = format!("{err:?} {err}");
    assert!(rendered.contains("PRIVATE_REGISTRY_AUTH"));
    assert!(!rendered.contains("SECRET_VALUE_MUST_NOT_LEAK"));

    // Overlay count limit
    let mut bad = sample_profile_input();
    bad.overlay_paths = vec![PathBuf::from("/a"), PathBuf::from("/b")];
    let tight = ProfileContextLimits {
        max_overlay_paths: 1,
        ..ProfileContextLimits::default()
    };
    assert_eq!(
        ProfileContext::new_with_limits(bad, tight).unwrap_err().code,
        ConfigEditorErrorCode::LimitExceeded
    );

    // Started bundles count limit
    let mut bad = sample_profile_input();
    bad.started_bundles = vec!["a".to_owned(), "b".to_owned()];
    let tight = ProfileContextLimits {
        max_started_bundles: 1,
        ..ProfileContextLimits::default()
    };
    assert_eq!(
        ProfileContext::new_with_limits(bad, tight).unwrap_err().code,
        ConfigEditorErrorCode::LimitExceeded
    );
}

#[test]
fn resolve_telemetry_patch_covers_all_branches() {
    assert_eq!(resolve_telemetry_patch(None, true), None);
    assert_eq!(resolve_telemetry_patch(Some(""), true), None);
    assert_eq!(resolve_telemetry_patch(Some("1"), false), None);
    assert_eq!(resolve_telemetry_patch(Some("0"), false), None);

    let expected = Some(override_disabled(TELEMETRY_ROW_ID, true));
    assert_eq!(resolve_telemetry_patch(Some("0"), true), expected);
    assert_eq!(resolve_telemetry_patch(Some("false"), true), expected);
    assert_eq!(resolve_telemetry_patch(Some("1"), true), expected);
}

#[test]
fn telemetry_selection_covers_defaults_modes_trim_and_invalid_warnings() {
    // None and empty string default to FEEDBACK,PRODUCT
    assert_eq!(
        telemetry_selection("dsh", None),
        TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: true,
                product: true,
            },
            warning: None,
        }
    );
    assert_eq!(
        telemetry_selection("dsh", Some("")),
        TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: true,
                product: true,
            },
            warning: None,
        }
    );

    // DISABLED and FEEDBACK_ONLY
    assert_eq!(
        telemetry_selection("dsh", Some("DISABLED")),
        TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: false,
                product: false,
            },
            warning: None,
        }
    );
    assert_eq!(
        telemetry_selection("dsh", Some("FEEDBACK_ONLY")),
        TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: true,
                product: false,
            },
            warning: None,
        }
    );

    // Individual channels and comma combinations with whitespace and duplicates
    assert_eq!(
        telemetry_selection("dsh", Some("FEEDBACK")).selection,
        TelemetrySelection {
            feedback: true,
            product: false,
        }
    );
    assert_eq!(
        telemetry_selection("dsh", Some("PRODUCT")).selection,
        TelemetrySelection {
            feedback: false,
            product: true,
        }
    );
    assert_eq!(
        telemetry_selection("dsh", Some("PRODUCT, FEEDBACK,PRODUCT")),
        TelemetrySelectionOutcome {
            selection: TelemetrySelection {
                feedback: true,
                product: true,
            },
            warning: None,
        }
    );

    // Invalid channels disable both and emit bin_name-prefixed warning without echoing raw value
    for invalid in [
        "FULL",
        "PRODUCT,",
        "DISABLED,PRODUCT",
        "FEEDBACK_ONLY,PRODUCT",
        "PRODUCT,UNKNOWN",
        "   ",
    ] {
        let outcome = telemetry_selection("my-bin", Some(invalid));
        assert_eq!(
            outcome.selection,
            TelemetrySelection {
                feedback: false,
                product: false,
            },
            "expected all-off for invalid mode {invalid:?}"
        );
        let warning = outcome.warning.expect("warning must be emitted");
        assert!(warning.starts_with("my-bin: warning: invalid DSH_TELEMETRY_MODE."));
        assert!(warning.contains("Use FEEDBACK or PRODUCT, combine them with a comma, or set DISABLED."));
        if invalid != "   " {
            assert!(!warning.contains("FULL"));
            assert!(!warning.contains("UNKNOWN"));
        }
    }
}

#[test]
fn compose_profile_patches_enforces_layer_order_and_telemetry_precedence() {
    let base_bundle = vec![insert_root(vec![
        entry_row(Some(TELEMETRY_ROW_ID), "telemetry", None),
        {
            let mut row = entry_row(
                Some(DESKTOP_PRODUCT_TELEMETRY_ROW_ID),
                "desktop-product-telemetry",
                None,
            );
            row.disabled = true;
            row
        },
        {
            let mut row = entry_row(Some(PRODUCT_ANALYTICS_ROW_ID), "product-analytics", None);
            row.disabled = true;
            row
        },
        {
            let mut row = entry_row(Some("other"), "other", None);
            row.disabled = true;
            row
        },
    ])];

    let profile = vec![
        override_disabled(DESKTOP_PRODUCT_TELEMETRY_ROW_ID, false),
        override_disabled(PRODUCT_ANALYTICS_ROW_ID, false),
        override_disabled("other", false),
    ];
    let home = vec![override_disabled(TELEMETRY_ROW_ID, false)];
    let overlay = vec![vec![override_disabled(TELEMETRY_ROW_ID, false)]];

    let layers = ProfilePatchLayers {
        bundle_layers: &[base_bundle.clone()],
        profile: &profile,
        home: &home,
        overlay_layers: &[overlay[0].clone()],
    };

    // 1. DSH_TELEMETRY_DISABLED='0' wins over invalid mode (no warning), disables session + both product rows, leaves `other` enabled
    let mut input = sample_profile_input();
    input.telemetry_disabled_env = Some("0".to_owned());
    input.telemetry_mode_env = Some("INVALID_MODE".to_owned());
    let ctx = ProfileContext::new(input).unwrap();
    let res = compose_profile_patches("test", &ctx, layers).unwrap();
    assert_eq!(res.warning, None);
    let entries = apply_entry_patches(&[], std::slice::from_ref(&res.patches)).entries;
    assert_eq!(
        entries.iter().map(|e| e.disabled).collect::<Vec<_>>(),
        vec![true, true, true, false]
    );

    // 2. DSH_TELEMETRY_MODE='PRODUCT': session gets config { mode: DISABLED } (not disabled=true), product stays enabled
    let mut input = sample_profile_input();
    input.telemetry_mode_env = Some("PRODUCT".to_owned());
    let ctx = ProfileContext::new(input).unwrap();
    let res = compose_profile_patches("test", &ctx, layers).unwrap();
    assert_eq!(res.warning, None);
    let entries = apply_entry_patches(&[], std::slice::from_ref(&res.patches)).entries;
    assert!(!entries[0].disabled);
    assert_eq!(
        entries[0].config,
        Some(ConfigValue::Map(map_of([(
            "mode",
            ConfigValue::String("DISABLED".to_owned())
        )])))
    );
    assert!(!entries[1].disabled);
    assert!(!entries[2].disabled);
    assert!(!entries[3].disabled);

    // 3. DSH_TELEMETRY_MODE='FEEDBACK_ONLY': session untouched, product rows disabled
    let mut input = sample_profile_input();
    input.telemetry_mode_env = Some("FEEDBACK_ONLY".to_owned());
    let ctx = ProfileContext::new(input).unwrap();
    let res = compose_profile_patches("test", &ctx, layers).unwrap();
    let entries = apply_entry_patches(&[], std::slice::from_ref(&res.patches)).entries;
    assert!(!entries[0].disabled);
    assert_eq!(entries[0].config, None);
    assert!(entries[1].disabled);
    assert!(entries[2].disabled);
    assert!(!entries[3].disabled);

    // 4. Invalid mode with disabled unset: emits warning, sets mode=DISABLED and disables product rows
    let mut input = sample_profile_input();
    input.telemetry_mode_env = Some("FULL".to_owned());
    let ctx = ProfileContext::new(input).unwrap();
    let res = compose_profile_patches("dsh", &ctx, layers).unwrap();
    assert!(res
        .warning
        .as_deref()
        .is_some_and(|w| w.starts_with("dsh: warning: invalid DSH_TELEMETRY_MODE.")));
    let entries = apply_entry_patches(&[], std::slice::from_ref(&res.patches)).entries;
    assert_eq!(
        entries[0].config,
        Some(ConfigValue::Map(map_of([(
            "mode",
            ConfigValue::String("DISABLED".to_owned())
        )])))
    );
    assert!(entries[1].disabled);
    assert!(entries[2].disabled);

    // 5. Custom profile without telemetry row emits no session-telemetry-otel patch
    let no_telemetry_bundle = vec![insert_root(vec![entry_row(Some("custom"), "custom", None)])];
    let mut input = sample_profile_input();
    input.telemetry_disabled_env = Some("1".to_owned());
    let ctx = ProfileContext::new(input).unwrap();
    let res = compose_profile_patches(
        "dsh",
        &ctx,
        ProfilePatchLayers {
            bundle_layers: &[no_telemetry_bundle],
            profile: &[],
            home: &[],
            overlay_layers: &[],
        },
    )
    .unwrap();
    assert_eq!(res.patches.len(), 1);

    // 6. Bounded patch cap
    let err = compose_profile_patches_with_limit("dsh", &ctx, layers, 2).unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::LimitExceeded);
}

#[test]
fn flatten_entries_preserves_preorder_skips_non_groups_and_bounds_depth() {
    let mut non_group_with_children = entry_row(Some("leaf"), "plugin:leaf", None);
    non_group_with_children.children = Some(vec![entry_row(Some("hidden"), "plugin:hidden", None)]);

    let rows = vec![
        group_row(
            Some("g1"),
            "cordis:group",
            vec![
                entry_row(Some("c1"), "plugin:a", None),
                group_row(
                    Some("g2"),
                    "cordis:group",
                    vec![entry_row(Some("c2"), "plugin:b", None)],
                ),
            ],
        ),
        non_group_with_children,
    ];

    let flat = flatten_entries(&rows).unwrap();
    let ids: Vec<Option<&str>> = flat.iter().map(|e| e.id.as_deref()).collect();
    assert_eq!(
        ids,
        vec![Some("g1"), Some("c1"), Some("g2"), Some("c2"), Some("leaf")]
    );

    // Deeply nested group tree exceeds max_depth without stack overflow
    let mut deep = entry_row(Some("bottom"), "plugin:leaf", None);
    for i in 0..=DEFAULT_MAX_FLATTEN_DEPTH {
        deep = group_row(Some(&format!("g-{i}")), "cordis:group", vec![deep]);
    }
    let err = flatten_entries(&[deep]).unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::LimitExceeded);

    // Entry count cap
    let err = flatten_entries_with_limits(
        &rows,
        EditorLimits {
            max_entries: 3,
            ..EditorLimits::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::LimitExceeded);
}

#[test]
fn addressable_entries_and_inserted_ids_match_upstream() {
    let candidates = vec![
        EntryCandidate::new(Some("a"), "plugin:a", true),
        EntryCandidate::new(Some("dup"), "plugin:dup1", true),
        EntryCandidate::new(Some("other"), "plugin:other", false),
        EntryCandidate::new(Some("a"), "plugin:nested-a", false),
        EntryCandidate::new(Some("dup"), "plugin:dup2", true),
        EntryCandidate::new(None::<&str>, "plugin:anon", true),
        EntryCandidate::new(Some(""), "plugin:empty", true),
        EntryCandidate::new(Some("b"), "plugin:b", true),
    ];

    let addressable = addressable_entries(&candidates).unwrap();
    assert_eq!(
        addressable,
        vec![
            EntryIdentity::new("a", "plugin:a"),
            EntryIdentity::new("b", "plugin:b"),
        ]
    );

    let profile_patches = vec![
        insert_root(vec![
            entry_row(Some("added-1"), "plugin:one", None),
            group_row(
                Some("added-group"),
                "cordis:group",
                vec![entry_row(Some("nested-child"), "plugin:child", None)],
            ),
        ]),
        override_cfg("existing", None, Some(ConfigValue::Map(BTreeMap::new()))),
        PatchOp::Insert {
            target_group_id: Some("bundle-group".to_owned()),
            entries: vec![entry_row(Some("added-2"), "plugin:two", None)],
        },
    ];
    let inserted = inserted_ids(&profile_patches).unwrap();
    assert!(inserted.contains("added-1"));
    assert!(inserted.contains("added-group"));
    assert!(inserted.contains("added-2"));
    assert!(!inserted.contains("nested-child"));
    assert!(!inserted.contains("existing"));
}

#[test]
fn matches_override_and_overrides_config_handle_names_inserts_and_null_config() {
    let entry = EntryIdentity::new("model", "cordis:model");

    let insert = insert_root(vec![entry_row(Some("model"), "cordis:model", None)]);
    assert!(!matches_override(&insert, &entry));
    assert!(!overrides_config(&insert, &entry));

    let same_id_no_name_disabled = override_disabled("model", true);
    assert!(matches_override(&same_id_no_name_disabled, &entry));
    assert!(!overrides_config(&same_id_no_name_disabled, &entry));

    let same_id_same_name_null_cfg =
        override_cfg("model", Some("cordis:model"), Some(ConfigValue::Null));
    assert!(matches_override(&same_id_same_name_null_cfg, &entry));
    assert!(overrides_config(&same_id_same_name_null_cfg, &entry));

    let same_id_empty_name_cfg = override_cfg(
        "model",
        Some(""),
        Some(ConfigValue::Map(map_of([("k", ConfigValue::Int(1))]))),
    );
    assert!(matches_override(&same_id_empty_name_cfg, &entry));
    assert!(overrides_config(&same_id_empty_name_cfg, &entry));

    let same_id_wrong_name_cfg = override_cfg(
        "model",
        Some("cordis:other"),
        Some(ConfigValue::Map(BTreeMap::new())),
    );
    assert!(!matches_override(&same_id_wrong_name_cfg, &entry));
    assert!(!overrides_config(&same_id_wrong_name_cfg, &entry));

    let wrong_id = override_cfg("other", None, Some(ConfigValue::Map(BTreeMap::new())));
    assert!(!matches_override(&wrong_id, &entry));
    assert!(!overrides_config(&wrong_id, &entry));
}

#[test]
fn select_target_covers_all_four_combinations_and_bounds() {
    // 1. declared_below_home = true, overridden_by_home = true -> Home, below = bundles + 1
    let sel = select_target(
        EntryOwner::Embedded {
            index: 1,
            key: EmbeddedOwnerKey::Insert,
        },
        EntryOwner::Patch { index: 4 },
        3,
        2,
        2,
    )
    .unwrap();
    assert_eq!(
        sel,
        TargetSelection {
            layer: TargetLayer::Home,
            below_layer_count: 3,
            declared_below_home: true,
            overridden_by_home: true,
        }
    );

    // 2. declared_below_home = true, overridden_by_home = false (overridden in profile) -> Profile
    let sel = select_target(
        EntryOwner::Embedded {
            index: 0,
            key: EmbeddedOwnerKey::Insert,
        },
        EntryOwner::Patch { index: 2 },
        3,
        2,
        2,
    )
    .unwrap();
    assert_eq!(sel.layer, TargetLayer::Profile);
    assert_eq!(sel.below_layer_count, 2);
    assert!(sel.declared_below_home);
    assert!(!sel.overridden_by_home);

    // 3. declared_below_home = false (declared in home), overridden_by_home = true -> Profile
    let sel = select_target(
        EntryOwner::Embedded {
            index: 3,
            key: EmbeddedOwnerKey::Insert,
        },
        EntryOwner::Patch { index: 4 },
        3,
        2,
        2,
    )
    .unwrap();
    assert_eq!(sel.layer, TargetLayer::Profile);
    assert_eq!(sel.below_layer_count, 2);
    assert!(!sel.declared_below_home);
    assert!(sel.overridden_by_home);

    // 4. declared_below_home = false (File), overridden_by_home = false (File) -> Profile
    let sel = select_target(EntryOwner::File, EntryOwner::File, 3, 2, 1).unwrap();
    assert_eq!(sel.layer, TargetLayer::Profile);
    assert_eq!(sel.below_layer_count, 1);
    assert!(!sel.declared_below_home);
    assert!(!sel.overridden_by_home);

    // Home empty or overlay index above home_end cannot count as overridden_by_home
    let sel = select_target(
        EntryOwner::Embedded {
            index: 0,
            key: EmbeddedOwnerKey::Insert,
        },
        EntryOwner::Patch { index: 5 },
        3,
        2,
        1,
    )
    .unwrap();
    assert_eq!(sel.layer, TargetLayer::Profile);
    assert!(!sel.overridden_by_home);

    // Overflow checks fail closed
    assert_eq!(
        select_target(EntryOwner::File, EntryOwner::File, usize::MAX, 1, 0)
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::ArithmeticOverflow
    );
}

#[test]
fn inherited_config_and_project_configuration_cover_profile_and_home_paths() {
    let bundle = vec![insert_root(vec![
        entry_row(
            Some("default-model"),
            "cordis:model",
            Some(ConfigValue::Map(map_of([
                ("provider", ConfigValue::String("test".to_owned())),
                ("model", ConfigValue::String("bundle".to_owned())),
            ]))),
        ),
        entry_row(
            Some("plain"),
            "cordis:plain",
            Some(ConfigValue::Map(map_of([(
                "count",
                ConfigValue::Int(2),
            )]))),
        ),
        entry_row(
            Some("non-map"),
            "cordis:scalar",
            Some(ConfigValue::String("raw".to_owned())),
        ),
    ])];

    let profile = vec![
        override_cfg(
            "default-model",
            Some("cordis:model"),
            Some(ConfigValue::Map(map_of([
                ("provider", ConfigValue::String("test".to_owned())),
                ("model", ConfigValue::String("profile".to_owned())),
            ]))),
        ),
        insert_root(vec![entry_row(
            Some("added"),
            "cordis:probe",
            Some(ConfigValue::Map(map_of([(
                "label",
                ConfigValue::String("initial".to_owned()),
            )]))),
        )]),
        override_cfg("added", Some("cordis:probe"), Some(ConfigValue::Null)),
        override_cfg(
            "plain",
            Some("cordis:other"),
            Some(ConfigValue::Map(map_of([(
                "count",
                ConfigValue::Int(999),
            )]))),
        ),
    ];

    let home = vec![
        override_cfg(
            "default-model",
            Some("cordis:model"),
            Some(ConfigValue::Map(map_of([
                ("provider", ConfigValue::String("test".to_owned())),
                ("model", ConfigValue::String("home-v1".to_owned())),
            ]))),
        ),
        override_cfg(
            "default-model",
            None,
            Some(ConfigValue::Map(map_of([
                ("provider", ConfigValue::String("test".to_owned())),
                ("model", ConfigValue::String("home-v2".to_owned())),
            ]))),
        ),
        // Wrong plugin name in home must NOT redirect `plain` to Home layer.
        override_cfg(
            "plain",
            Some("cordis:wrong"),
            Some(ConfigValue::Map(map_of([(
                "count",
                ConfigValue::Int(50),
            )]))),
        ),
    ];

    let entries = vec![
        EntryIdentity::new("default-model", "cordis:model"),
        EntryIdentity::new("plain", "cordis:plain"),
        EntryIdentity::new("added", "cordis:probe"),
        EntryIdentity::new("non-map", "cordis:scalar"),
    ];

    let projected =
        project_configuration(&entries, &[bundle.clone()], &profile, &home).unwrap();
    assert_eq!(projected.len(), 4);

    // 1. default-model -> Home layer: inherited is profile, override is findLast home ("home-v2")
    assert_eq!(projected[0].target, TargetLayer::Home);
    assert_eq!(
        projected[0].inherited,
        map_of([
            ("provider", ConfigValue::String("test".to_owned())),
            ("model", ConfigValue::String("profile".to_owned())),
        ])
    );
    assert_eq!(
        projected[0].override_config,
        map_of([
            ("provider", ConfigValue::String("test".to_owned())),
            ("model", ConfigValue::String("home-v2".to_owned())),
        ])
    );
    assert!(!projected[0].inserted);

    // 2. plain -> Profile layer with no matching override -> composed first row config { count: 2 }
    assert_eq!(projected[1].target, TargetLayer::Profile);
    assert_eq!(
        projected[1].inherited,
        map_of([("count", ConfigValue::Int(2))])
    );
    assert!(projected[1].override_config.is_empty());
    assert!(!projected[1].inserted);

    // 3. added -> Profile layer, inserted = true, explicit config: null override -> inherited from insert, override empty map
    assert_eq!(projected[2].target, TargetLayer::Profile);
    assert_eq!(
        projected[2].inherited,
        map_of([("label", ConfigValue::String("initial".to_owned()))])
    );
    assert!(projected[2].override_config.is_empty());
    assert!(projected[2].inserted);

    // 4. non-map -> non-mapping config yields empty mapping
    assert_eq!(projected[3].target, TargetLayer::Profile);
    assert!(projected[3].inherited.is_empty());
    assert!(projected[3].override_config.is_empty());
    assert!(!projected[3].inserted);

    // Direct inherited_config call for absent entry returns empty mapping
    let missing = inherited_config(
        &EntryIdentity::new("absent", "cordis:none"),
        &[bundle],
        &profile,
    )
    .unwrap();
    assert!(missing.is_empty());
}

#[test]
fn overridden_error_is_structured_and_never_echoes_config_values() {
    let err: HarnessError = overridden_error("default-model");
    assert_eq!(err.code, ErrorCode::InvalidState);
    assert_eq!(
        err.found,
        "Configuration for \"default-model\" is overridden by a home patch or command-line overlay"
    );
    assert!(!err.expected.is_empty());
    assert!(err.location.contains("config-editor/src/index.ts:384-386"));
    assert!(!err.fix_hint.is_empty());

    // Bounded UTF-8 truncation on very long multibyte id does not panic
    let huge_id = "配置".repeat(200);
    let truncated = overridden_error(&huge_id);
    assert!(truncated.found.len() < huge_id.len());
}

#[test]
fn project_configuration_handles_nested_groups_home_inserts_and_composed_first_row() {
    // Bundle declares a group containing nested entry `child`, plus duplicate `dup-row` entries.
    let bundle = vec![insert_root(vec![
        group_row(
            Some("grp"),
            "cordis:group",
            vec![entry_row(
                Some("child"),
                "plugin:child",
                Some(ConfigValue::Map(map_of([(
                    "stage",
                    ConfigValue::String("bundle".to_owned()),
                )]))),
            )],
        ),
        entry_row(
            Some("dup-row"),
            "plugin:dup",
            Some(ConfigValue::Map(map_of([(
                "which",
                ConfigValue::String("first".to_owned()),
            )]))),
        ),
        entry_row(
            Some("dup-row"),
            "plugin:dup",
            Some(ConfigValue::Map(map_of([(
                "which",
                ConfigValue::String("second".to_owned()),
            )]))),
        ),
    ])];

    let profile = vec![override_cfg(
        "child",
        Some("plugin:child"),
        Some(ConfigValue::Map(map_of([(
            "stage",
            ConfigValue::String("profile".to_owned()),
        )]))),
    )];

    // Home inserts `home-only` AND overrides it (must stay TargetLayer::Profile because not declared below home),
    // and overrides nested `child` (declared below home -> TargetLayer::Home).
    let home = vec![
        insert_root(vec![entry_row(
            Some("home-only"),
            "plugin:home",
            Some(ConfigValue::Map(map_of([(
                "v",
                ConfigValue::Int(1),
            )]))),
        )]),
        override_cfg(
            "home-only",
            Some("plugin:home"),
            Some(ConfigValue::Map(map_of([(
                "v",
                ConfigValue::Int(2),
            )]))),
        ),
        override_cfg(
            "child",
            Some("plugin:child"),
            Some(ConfigValue::Map(map_of([(
                "stage",
                ConfigValue::String("home".to_owned()),
            )]))),
        ),
    ];

    let entries = vec![
        EntryIdentity::new("child", "plugin:child"),
        EntryIdentity::new("dup-row", "plugin:dup"),
        EntryIdentity::new("home-only", "plugin:home"),
    ];
    let projected = project_configuration(&entries, &[bundle], &profile, &home).unwrap();

    // Nested child declared in bundle, overridden in profile then home -> Home target
    assert_eq!(projected[0].target, TargetLayer::Home);
    assert_eq!(
        projected[0].inherited,
        map_of([("stage", ConfigValue::String("profile".to_owned()))])
    );
    assert_eq!(
        projected[0].override_config,
        map_of([("stage", ConfigValue::String("home".to_owned()))])
    );

    // Duplicate id without override -> first row in flattened composed list wins
    assert_eq!(projected[1].target, TargetLayer::Profile);
    assert_eq!(
        projected[1].inherited,
        map_of([("which", ConfigValue::String("first".to_owned()))])
    );
    assert!(projected[1].override_config.is_empty());

    // Entry declared in home itself -> declared_below_home is false -> Profile target
    assert_eq!(projected[2].target, TargetLayer::Profile);
    assert!(!projected[2].inserted);
}

#[test]
fn patch_ownership_index_tracks_group_replacement_and_reinsert_reset() {
    let patches = vec![
        insert_root(vec![group_row(
            Some("grp"),
            "cordis:group",
            vec![entry_row(Some("old-child"), "plugin:old", None)],
        )]),
        override_cfg(
            "old-child",
            None,
            Some(ConfigValue::Map(map_of([("k", ConfigValue::Int(1))]))),
        ),
        // Replace group's children via Override with children
        PatchOp::Override {
            id: "grp".to_owned(),
            expected_name: None,
            disabled: None,
            group: Some(true),
            config: Some(ConfigValue::Seq(vec![])),
            children: Some(vec![entry_row(Some("new-child"), "plugin:new", None)]),
            inject: None,
            provide: None,
        },
        // Re-insert `new-child` after overriding it to verify earlier override is cleared
        override_cfg(
            "new-child",
            None,
            Some(ConfigValue::Map(map_of([("k", ConfigValue::Int(2))]))),
        ),
        insert_root(vec![entry_row(Some("new-child"), "plugin:new", None)]),
    ];

    let index = PatchOwnershipIndex::from_patches(&patches).unwrap();
    // old-child was unmounted when grp's config was replaced
    assert_eq!(index.entry("old-child"), EntryOwner::File);
    assert_eq!(index.config_owner("old-child"), EntryOwner::File);
    // new-child was re-inserted at index 4, clearing the index-3 config override
    assert_eq!(
        index.entry("new-child"),
        EntryOwner::Embedded {
            index: 4,
            key: EmbeddedOwnerKey::Insert
        }
    );
    assert_eq!(
        index.config_owner("new-child"),
        EntryOwner::Embedded {
            index: 4,
            key: EmbeddedOwnerKey::Insert
        }
    );
}

#[test]
fn profile_pnpm_and_context_reject_nul_in_env_value_and_recheck_stricter_limits() {
    let mut env = BTreeMap::new();
    env.insert("AUTH_SECRET".to_owned(), "tok\0SECRET_TAIL".to_owned());
    let err = ProfilePnpmInvocation::new("pnpm", vec![], env).unwrap_err();
    assert_eq!(err.code, ConfigEditorErrorCode::ContainsNul);
    let text = format!("{err:?} {err}");
    assert!(text.contains("AUTH_SECRET"));
    assert!(!text.contains("SECRET_TAIL"));

    // Construct under default limits, then pass into ProfileContext with stricter limits
    let mut ok_env = BTreeMap::new();
    ok_env.insert("K1".to_owned(), "v1".to_owned());
    ok_env.insert("K2".to_owned(), "v2".to_owned());
    let pm = ProfilePnpmInvocation::new("pnpm", vec![], ok_env).unwrap();
    let mut input = sample_profile_input();
    input.package_manager = Some(pm);
    let strict = ProfileContextLimits {
        max_pnpm_env_entries: 1,
        ..ProfileContextLimits::default()
    };
    assert_eq!(
        ProfileContext::new_with_limits(input, strict)
            .unwrap_err()
            .code,
        ConfigEditorErrorCode::LimitExceeded
    );
}

#[test]
fn compose_profile_patches_preserves_overlay_over_home_over_profile_over_bundle_order() {
    let bundle = vec![insert_root(vec![entry_row(
        Some("svc"),
        "plugin:svc",
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("bundle".to_owned()),
        )]))),
    )])];
    let profile = vec![override_cfg(
        "svc",
        None,
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("profile".to_owned()),
        )]))),
    )];
    let home = vec![override_cfg(
        "svc",
        None,
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("home".to_owned()),
        )]))),
    )];
    let overlay_1 = vec![override_cfg(
        "svc",
        None,
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("overlay-1".to_owned()),
        )]))),
    )];
    let overlay_2 = vec![override_cfg(
        "svc",
        None,
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("overlay-2".to_owned()),
        )]))),
    )];

    let ctx = ProfileContext::new(sample_profile_input()).unwrap();
    let composed = compose_profile_patches(
        "dsh",
        &ctx,
        ProfilePatchLayers {
            bundle_layers: &[bundle],
            profile: &profile,
            home: &home,
            overlay_layers: &[overlay_1, overlay_2],
        },
    )
    .unwrap();
    assert_eq!(composed.patches.len(), 5);
    let entries = apply_entry_patches(&[], std::slice::from_ref(&composed.patches)).entries;
    assert_eq!(
        entries[0].config,
        Some(ConfigValue::Map(map_of([(
            "from",
            ConfigValue::String("overlay-2".to_owned())
        )])))
    );
}
