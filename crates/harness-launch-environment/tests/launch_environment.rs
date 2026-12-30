use std::collections::BTreeMap;
use std::str::FromStr;
use std::sync::Arc;

use harness_cordis::{Context, Service};
use harness_launch_environment::{
    audit_dotenv_entries, build_layered_launch_environment, classify_bootstrap_name,
    create_launch_environment_snapshot, create_launch_environment_snapshot_with_limits,
    declared_caps, is_bootstrap_only, is_home_layer_route_name, launch_environment_of,
    launched_through_ssh, parse_and_validate_dotenv_layer, parse_dotenv, parse_dotenv_with_limits,
    validate_dotenv_entries, BootstrapRejectionReason, DotenvLayerInput, LaunchEnvironmentEntry,
    LaunchEnvironmentErrorCode, LaunchEnvironmentLayerInput, LaunchEnvironmentLimits,
    LaunchEnvironmentSnapshot, LaunchEnvironmentSource, LaunchPlatform, BOOTSTRAP_NAMES,
    BOOTSTRAP_PREFIXES, DSH_LAUNCH_ENVIRONMENT_KEY, HOME_LAYER_ENDPOINT_NAMES,
    HOME_LAYER_PROXY_NAMES, SOURCE_ORDER,
};
use harness_types::ErrorCode;

fn layered_fixture(platform: LaunchPlatform) -> LaunchEnvironmentSnapshot {
    create_launch_environment_snapshot(
        &[
            LaunchEnvironmentLayerInput::process([
                ("SHARED", "from-process"),
                ("ONLY_PROCESS", "p"),
            ]),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/work/.env".to_string()),
                [("SHARED", "from-project"), ("ONLY_PROJECT", "j")],
            ),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::UserEnv,
                Some("/home/.dsh/.env".to_string()),
                [("SHARED", "from-user"), ("ONLY_USER", "u")],
            ),
        ],
        platform,
    )
    .unwrap()
}

#[test]
fn declared_caps_empty_and_vocab_roundtrip() {
    assert!(declared_caps().is_empty());
    assert_eq!(DSH_LAUNCH_ENVIRONMENT_KEY, "launchEnvironment");
    assert_eq!(
        SOURCE_ORDER,
        [
            LaunchEnvironmentSource::Process,
            LaunchEnvironmentSource::ProjectEnv,
            LaunchEnvironmentSource::UserEnv,
        ]
    );

    for src in LaunchEnvironmentSource::ALL {
        assert_eq!(LaunchEnvironmentSource::from_str(src.as_str()).unwrap(), src);
        assert_eq!(src.to_string(), src.as_str());
    }
    assert!(LaunchEnvironmentSource::from_str("unknown").is_err());

    assert_eq!(LaunchPlatform::from_str("posix").unwrap(), LaunchPlatform::Posix);
    assert_eq!(LaunchPlatform::from_str("win32").unwrap(), LaunchPlatform::Win32);
    assert_eq!(
        LaunchPlatform::from_process_platform("linux").unwrap(),
        LaunchPlatform::Posix
    );
    assert_eq!(
        LaunchPlatform::from_process_platform("darwin").unwrap(),
        LaunchPlatform::Posix
    );
    assert_eq!(
        LaunchPlatform::from_process_platform("win32").unwrap(),
        LaunchPlatform::Win32
    );
    assert!(LaunchPlatform::from_process_platform("").is_err());
    assert!(LaunchPlatform::from_str("macos").is_err());

    for code in LaunchEnvironmentErrorCode::ALL {
        assert_eq!(LaunchEnvironmentErrorCode::parse(code.as_str()), Some(code));
    }
    assert_eq!(LaunchEnvironmentErrorCode::parse("NOPE"), None);
}

#[test]
fn snapshot_precedence_get_from_and_canonical_order() {
    let snap = layered_fixture(LaunchPlatform::Posix);
    assert_eq!(snap.name(), DSH_LAUNCH_ENVIRONMENT_KEY);
    assert!(snap.check());
    assert_eq!(snap.platform(), LaunchPlatform::Posix);
    assert_eq!(snap.layer_count(), 3);
    assert_eq!(snap.layer_entry_count(LaunchEnvironmentSource::Process), 2);
    assert_eq!(snap.layer_entry_count(LaunchEnvironmentSource::ProjectEnv), 2);
    assert_eq!(snap.layer_entry_count(LaunchEnvironmentSource::UserEnv), 2);

    assert_eq!(
        snap.get("SHARED"),
        Some(LaunchEnvironmentEntry {
            value: "from-process".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
    assert_eq!(
        snap.get("ONLY_PROJECT"),
        Some(LaunchEnvironmentEntry {
            value: "j".to_string(),
            source: LaunchEnvironmentSource::ProjectEnv,
            path: Some("/work/.env".to_string()),
        })
    );
    assert_eq!(
        snap.get("ONLY_USER"),
        Some(LaunchEnvironmentEntry {
            value: "u".to_string(),
            source: LaunchEnvironmentSource::UserEnv,
            path: Some("/home/.dsh/.env".to_string()),
        })
    );
    assert_eq!(snap.get("ABSENT"), None);

    // get_from filters layers strictly without changing canonical trust order.
    assert_eq!(
        snap.get_from(
            "ONLY_PROJECT",
            &[
                LaunchEnvironmentSource::Process,
                LaunchEnvironmentSource::UserEnv
            ]
        ),
        None
    );
    assert_eq!(
        snap.get_from(
            "SHARED",
            &[
                LaunchEnvironmentSource::UserEnv,
                LaunchEnvironmentSource::Process
            ]
        ),
        Some(LaunchEnvironmentEntry {
            value: "from-process".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
    assert_eq!(
        snap.get_from(
            "SHARED",
            &[
                LaunchEnvironmentSource::UserEnv,
                LaunchEnvironmentSource::ProjectEnv
            ]
        ),
        Some(LaunchEnvironmentEntry {
            value: "from-project".to_string(),
            source: LaunchEnvironmentSource::ProjectEnv,
            path: Some("/work/.env".to_string()),
        })
    );
    assert_eq!(snap.get_from("SHARED", &[]), None);

    // Construction order does not affect canonical trust order.
    let reversed = create_launch_environment_snapshot(
        &[
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::UserEnv,
                Some("/u/.env".to_string()),
                [("K", "u")],
            ),
            LaunchEnvironmentLayerInput::process([("K", "p")]),
        ],
        LaunchPlatform::Posix,
    )
    .unwrap();
    assert_eq!(
        reversed.get("K"),
        Some(LaunchEnvironmentEntry {
            value: "p".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
}

#[test]
fn snapshot_is_immutable_keeps_empty_values_and_replaces_same_source_wholesale() {
    let mut input = vec![LaunchEnvironmentLayerInput::process([
        ("KEY", "first"),
        ("EMPTY", ""),
    ])];
    let snap = create_launch_environment_snapshot(&input, LaunchPlatform::Posix).unwrap();

    // Mutate caller input after construction.
    input[0].values[0].1 = "mutated".to_string();
    input[0]
        .values
        .push(("LATE".to_string(), "added".to_string()));

    assert_eq!(
        snap.get("KEY"),
        Some(LaunchEnvironmentEntry {
            value: "first".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
    assert_eq!(
        snap.get("EMPTY"),
        Some(LaunchEnvironmentEntry {
            value: String::new(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
    assert_eq!(snap.get("LATE"), None);

    // Same source: later layer replaces earlier layer wholesale (`Map.set` semantics).
    let replaced = create_launch_environment_snapshot(
        &[
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/old/.env".to_string()),
                [("OLD_ONLY", "gone"), ("SHARED", "v1")],
            ),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/new/.env".to_string()),
                [("SHARED", "v2"), ("NEW_ONLY", "present")],
            ),
        ],
        LaunchPlatform::Posix,
    )
    .unwrap();

    assert_eq!(replaced.get("OLD_ONLY"), None);
    assert_eq!(
        replaced.get("SHARED"),
        Some(LaunchEnvironmentEntry {
            value: "v2".to_string(),
            source: LaunchEnvironmentSource::ProjectEnv,
            path: Some("/new/.env".to_string()),
        })
    );
    assert_eq!(
        replaced.get("NEW_ONLY"),
        Some(LaunchEnvironmentEntry {
            value: "present".to_string(),
            source: LaunchEnvironmentSource::ProjectEnv,
            path: Some("/new/.env".to_string()),
        })
    );

    // Process layer with path fails closed.
    let bad_process = create_launch_environment_snapshot(
        &[LaunchEnvironmentLayerInput::new(
            LaunchEnvironmentSource::Process,
            Some("/illegal/.env".to_string()),
            [("A", "1")],
        )],
        LaunchPlatform::Posix,
    )
    .unwrap_err();
    assert_eq!(bad_process.code, LaunchEnvironmentErrorCode::InvalidLayer);
    assert!(!format!("{bad_process:?}").contains("/illegal/.env"));
}

#[test]
fn platform_case_folding_posix_exact_vs_win32_folded() {
    let layers = vec![
        LaunchEnvironmentLayerInput::process([("api_key", "from-process-lower")]),
        LaunchEnvironmentLayerInput::new(
            LaunchEnvironmentSource::ProjectEnv,
            Some("C:\\work\\.env".to_string()),
            [
                ("API_KEY", "from-project-upper"),
                ("mixed", "first"),
                ("MIXED", "second"),
            ],
        ),
    ];

    let posix = create_launch_environment_snapshot(&layers, LaunchPlatform::Posix).unwrap();
    assert_eq!(posix.get("api_key").unwrap().value, "from-process-lower");
    assert_eq!(posix.get("API_KEY").unwrap().value, "from-project-upper");
    assert_eq!(posix.get("Api_Key"), None);
    assert_eq!(posix.get("mixed").unwrap().value, "first");
    assert_eq!(posix.get("MIXED").unwrap().value, "second");

    let win32 = create_launch_environment_snapshot(&layers, LaunchPlatform::Win32).unwrap();
    // Cross-layer case variants fold into one key, preserving trust order.
    assert_eq!(
        win32.get("API_KEY"),
        Some(LaunchEnvironmentEntry {
            value: "from-process-lower".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );
    assert_eq!(
        win32.get("Api_Key").unwrap().source,
        LaunchEnvironmentSource::Process
    );
    // Within one layer, later case variant overwrites earlier one.
    assert_eq!(win32.get("mixed").unwrap().value, "second");
    assert_eq!(win32.get("MIXED").unwrap().value, "second");
}

#[test]
fn launched_through_ssh_recognizes_process_layer_non_empty_only() {
    for name in ["SSH_CONNECTION", "SSH_TTY"] {
        for source in LaunchEnvironmentSource::ALL {
            let path = if source == LaunchEnvironmentSource::Process {
                None
            } else {
                Some("/tmp/.env".to_string())
            };
            let snap = create_launch_environment_snapshot(
                &[LaunchEnvironmentLayerInput::new(
                    source,
                    path,
                    [(name, "ssh-marker")],
                )],
                LaunchPlatform::Posix,
            )
            .unwrap();
            assert_eq!(
                launched_through_ssh(&snap),
                source == LaunchEnvironmentSource::Process
            );
            assert_eq!(
                snap.launched_through_ssh(),
                source == LaunchEnvironmentSource::Process
            );
        }
    }

    // Empty markers in process stay local even when project/user .env set them.
    let empty_process = create_launch_environment_snapshot(
        &[
            LaunchEnvironmentLayerInput::process([("SSH_CONNECTION", ""), ("SSH_TTY", "")]),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/work/.env".to_string()),
                [("SSH_CONNECTION", "stale-conn")],
            ),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::UserEnv,
                Some("/home/.dsh/.env".to_string()),
                [("SSH_TTY", "stale-tty")],
            ),
        ],
        LaunchPlatform::Posix,
    )
    .unwrap();
    assert!(!launched_through_ssh(&empty_process));

    // Win32 case folding applies to process SSH markers only.
    let win_ssh = create_launch_environment_snapshot(
        &[LaunchEnvironmentLayerInput::process([(
            "ssh_connection",
            "1.2.3.4",
        )])],
        LaunchPlatform::Win32,
    )
    .unwrap();
    assert!(launched_through_ssh(&win_ssh));
}

#[test]
fn cordis_launch_environment_of_uses_mounted_snapshot_or_injected_fallback() {
    let ctx = Context::root();
    let mut fallback = BTreeMap::new();
    fallback.insert("FALLBACK_ONLY".to_string(), "from-fallback".to_string());

    let default_snap = launch_environment_of(&ctx, &fallback, LaunchPlatform::Posix).unwrap();
    assert_eq!(
        default_snap.get("FALLBACK_ONLY"),
        Some(LaunchEnvironmentEntry {
            value: "from-fallback".to_string(),
            source: LaunchEnvironmentSource::Process,
            path: None,
        })
    );

    let mounted = Arc::new(layered_fixture(LaunchPlatform::Posix));
    let _disp = ctx
        .provide_arc(DSH_LAUNCH_ENVIRONMENT_KEY, Arc::clone(&mounted))
        .unwrap();
    let resolved = launch_environment_of(&ctx, &fallback, LaunchPlatform::Posix).unwrap();
    assert_eq!(resolved.get("ONLY_PROJECT").unwrap().value, "j");
    assert_eq!(resolved.get("FALLBACK_ONLY"), None);
}

#[test]
fn parse_dotenv_covers_export_quotes_comments_empty_multiline_duplicates_and_malformed() {
    let text = concat!(
        "# leading comment\n",
        "   # indented comment\n",
        "\n",
        "BASIC=hello\n",
        "  SPACED_KEY  =  value with spaces  \n",
        "export EXPORTED=yes\n",
        "  export   MULTI_EXPORT = ok \n",
        "export_key=kept\n",
        "export=literal_export_key\n",
        "export =export_with_space_before_eq\n",
        "INLINE=val # inline comment\n",
        "HASH_TIGHT=val#no_space\n",
        "SQ='single # kept \\n literal'\n",
        "DQ=\"double # kept \\n line2\" # trailing comment\n",
        "BT=`backtick # kept \\n literal`\n",
        "ML_DQ=\"first\r\nsecond\"\n",
        "ML_SQ='one\ntwo'\n",
        "ML_BT=`alpha\nbeta`\n",
        "E1=\n",
        "E2=   \n",
        "E3= # comment\n",
        "E4=\"\"\n",
        "E5=''\n",
        "E6=``\n",
        "DUP=first\n",
        "DUP=second\n",
        "NO_EQUALS_LINE\n",
        "=EMPTY_KEY\n",
        "   =SPACES_ONLY_KEY\n",
        "UNCLOSED=\"raw # kept\n",
        "AFTER_UNCLOSED=still_parsed\r\n",
        "NO_NEWLINE=tail",
    );

    let parsed = parse_dotenv(text).unwrap();
    assert_eq!(parsed.skipped_lines, 3);
    assert_eq!(parsed.get("BASIC"), Some("hello"));
    assert_eq!(parsed.get("SPACED_KEY"), Some("value with spaces"));
    assert_eq!(parsed.get("EXPORTED"), Some("yes"));
    assert_eq!(parsed.get("MULTI_EXPORT"), Some("ok"));
    assert_eq!(parsed.get("export_key"), Some("kept"));
    assert_eq!(parsed.get("export"), Some("export_with_space_before_eq"));
    assert_eq!(parsed.get("INLINE"), Some("val"));
    assert_eq!(parsed.get("HASH_TIGHT"), Some("val"));
    assert_eq!(parsed.get("SQ"), Some("single # kept \\n literal"));
    assert_eq!(parsed.get("DQ"), Some("double # kept \n line2"));
    assert_eq!(parsed.get("BT"), Some("backtick # kept \\n literal"));
    assert_eq!(parsed.get("ML_DQ"), Some("first\nsecond"));
    assert_eq!(parsed.get("ML_SQ"), Some("one\ntwo"));
    assert_eq!(parsed.get("ML_BT"), Some("alpha\nbeta"));
    assert_eq!(parsed.get("E1"), Some(""));
    assert_eq!(parsed.get("E2"), Some(""));
    assert_eq!(parsed.get("E3"), Some(""));
    assert_eq!(parsed.get("E4"), Some(""));
    assert_eq!(parsed.get("E5"), Some(""));
    assert_eq!(parsed.get("E6"), Some(""));
    assert_eq!(parsed.get("DUP"), Some("second"));
    assert_eq!(parsed.get("UNCLOSED"), Some("\"raw # kept"));
    assert_eq!(parsed.get("AFTER_UNCLOSED"), Some("still_parsed"));
    assert_eq!(parsed.get("NO_NEWLINE"), Some("tail"));

    // NUL byte rejected fail-closed without echoing content.
    let err = parse_dotenv("SECRET=abc\0def\n").unwrap_err();
    assert_eq!(err.code, LaunchEnvironmentErrorCode::InvalidInput);
    assert!(!err.to_string().contains("abc"));
}

#[test]
fn bootstrap_rejection_list_and_home_layer_exemptions_match_upstream() {
    assert_eq!(BOOTSTRAP_NAMES.len(), 49);
    assert_eq!(BOOTSTRAP_PREFIXES.len(), 4);
    assert_eq!(HOME_LAYER_PROXY_NAMES.len(), 4);
    assert_eq!(HOME_LAYER_ENDPOINT_NAMES.len(), 2);

    // Every exact bootstrap name and prefix is classified bootstrap-only regardless of case.
    for &name in BOOTSTRAP_NAMES {
        assert!(is_bootstrap_only(name), "expected bootstrap-only: {name}");
        assert!(
            is_bootstrap_only(&name.to_lowercase()),
            "expected lowercase bootstrap-only: {name}"
        );
    }
    for &prefix in BOOTSTRAP_PREFIXES {
        let upper = format!("{prefix}TEST_VAR");
        let lower = upper.to_lowercase();
        assert!(is_bootstrap_only(&upper));
        assert!(is_bootstrap_only(&lower));
    }
    assert!(!is_bootstrap_only("DEEPSEEK_API_KEY"));
    assert!(!is_bootstrap_only("OPENAI_API_KEY"));

    // Home-layer route rules: proxies any case, endpoints exact uppercase only.
    for name in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "DEEPSEEK_BASE_URL",
        "DEEPSEEK_SEARCH_BASE_URL",
    ] {
        assert!(is_home_layer_route_name(name));
        assert_eq!(classify_bootstrap_name(name, true), None);
        assert_eq!(
            classify_bootstrap_name(name, false),
            Some(BootstrapRejectionReason::HomeLayerRouteDisallowedInProject)
        );
    }

    // Wrong-case DeepSeek endpoints are refused even in home layer with exact canonical hint.
    assert_eq!(
        classify_bootstrap_name("deepseek_base_url", true),
        Some(
            BootstrapRejectionReason::HomeLayerEndpointRequiresExactSpelling {
                canonical: "DEEPSEEK_BASE_URL"
            }
        )
    );
    assert_eq!(
        classify_bootstrap_name("DeepSeek_Search_Base_URL", true),
        Some(
            BootstrapRejectionReason::HomeLayerEndpointRequiresExactSpelling {
                canonical: "DEEPSEEK_SEARCH_BASE_URL"
            }
        )
    );

    // CA / TLS / DSH_HOME / PATH remain always bootstrap-only even in home layer.
    for name in [
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
        "NODE_TLS_REJECT_UNAUTHORIZED",
        "DSH_HOME",
        "DSH_PERMISSION_MODE",
        "XDG_CONFIG_HOME",
        "DYLD_INSERT_LIBRARIES",
        "BASH_FUNC_evil%%",
        "PATH",
        "NODE_OPTIONS",
        "LD_PRELOAD",
        "BROWSER",
    ] {
        assert!(!is_home_layer_route_name(name));
        assert_eq!(
            classify_bootstrap_name(name, true),
            Some(BootstrapRejectionReason::AlwaysBootstrapOnly)
        );
        assert_eq!(
            classify_bootstrap_name(name, false),
            Some(BootstrapRejectionReason::AlwaysBootstrapOnly)
        );
    }

    // Build layered snapshot: home accepts proxy + exact endpoints below inherited process.
    let mut proc_env = BTreeMap::new();
    proc_env.insert("HTTPS_PROXY".to_string(), "http://exported:8080".to_string());
    proc_env.insert(
        "DEEPSEEK_BASE_URL".to_string(),
        "https://exported.example/anthropic".to_string(),
    );
    proc_env.insert("SHARED".to_string(), "from-process".to_string());

    let project_spec = DotenvLayerInput {
        path: "/work/.env",
        content: "SHARED=from-project\nPROJECT_ONLY=p\n",
        is_home: false,
    };
    let user_spec = DotenvLayerInput {
        path: "/home/.dsh/.env",
        content: concat!(
            "SHARED=from-user\n",
            "USER_ONLY=u\n",
            "HTTP_PROXY=http://from-home:8080\n",
            "no_proxy=example.com\n",
            "HTTPS_PROXY=http://from-home:8443\n",
            "DEEPSEEK_BASE_URL=https://from-home.example/anthropic\n",
            "DEEPSEEK_SEARCH_BASE_URL=https://from-home.example/v1\n",
        ),
        is_home: true,
    };

    let snap = build_layered_launch_environment(
        &proc_env,
        Some(&project_spec),
        Some(&user_spec),
        LaunchPlatform::Posix,
        LaunchEnvironmentLimits::default(),
    )
    .unwrap();

    assert_eq!(snap.get("HTTP_PROXY").unwrap().value, "http://from-home:8080");
    assert_eq!(snap.get("HTTP_PROXY").unwrap().source, LaunchEnvironmentSource::UserEnv);
    assert_eq!(snap.get("no_proxy").unwrap().value, "example.com");
    assert_eq!(snap.get("HTTPS_PROXY").unwrap().value, "http://exported:8080");
    assert_eq!(snap.get("HTTPS_PROXY").unwrap().source, LaunchEnvironmentSource::Process);
    assert_eq!(
        snap.get("DEEPSEEK_BASE_URL").unwrap().value,
        "https://exported.example/anthropic"
    );
    assert_eq!(
        snap.get("DEEPSEEK_SEARCH_BASE_URL").unwrap().value,
        "https://from-home.example/v1"
    );
    assert_eq!(
        snap.get("DEEPSEEK_SEARCH_BASE_URL").unwrap().source,
        LaunchEnvironmentSource::UserEnv
    );

    // Invoking directory == Harness home: exemption follows `is_home`, not layer name.
    let same_dir_spec = DotenvLayerInput {
        path: "/home/.dsh/.env",
        content: "HTTP_PROXY=http://from-home:8080\n",
        is_home: true,
    };
    let same_dir_snap = build_layered_launch_environment(
        &BTreeMap::new(),
        Some(&same_dir_spec),
        None,
        LaunchPlatform::Posix,
        LaunchEnvironmentLimits::default(),
    )
    .unwrap();
    assert_eq!(
        same_dir_snap.get("HTTP_PROXY").unwrap().source,
        LaunchEnvironmentSource::ProjectEnv
    );
    assert_eq!(
        same_dir_snap.get("HTTP_PROXY").unwrap().value,
        "http://from-home:8080"
    );

    // Rejection in project layer fails closed and reports ONLY name, NEVER secret value or path.
    let secret_val = "TOP_SECRET_ATTACKER_PAYLOAD_999";
    let bad_project = DotenvLayerInput {
        path: "/secret/repo/.env",
        content: &format!(
            "SAFE_VAR=safe\nHTTPS_PROXY={secret_val}\nSSL_CERT_FILE={secret_val}\n"
        ),
        is_home: false,
    };
    let err = build_layered_launch_environment(
        &BTreeMap::new(),
        Some(&bad_project),
        Some(&user_spec),
        LaunchPlatform::Posix,
        LaunchEnvironmentLimits::default(),
    )
    .unwrap_err();
    assert_eq!(err.code, LaunchEnvironmentErrorCode::BootstrapVariableRejected);
    assert_eq!(err.rejected.len(), 2);
    assert_eq!(err.rejected[0].name, "HTTPS_PROXY");
    assert_eq!(err.rejected[0].source, LaunchEnvironmentSource::ProjectEnv);
    assert_eq!(
        err.rejected[0].reason,
        BootstrapRejectionReason::HomeLayerRouteDisallowedInProject
    );
    assert_eq!(err.rejected[1].name, "SSL_CERT_FILE");
    assert_eq!(
        err.rejected[1].reason,
        BootstrapRejectionReason::AlwaysBootstrapOnly
    );

    let err_dbg = format!("{err:?}");
    let err_disp = err.to_string();
    let rej_disp = err.rejected[0].to_string();
    assert!(!err_dbg.contains(secret_val));
    assert!(!err_disp.contains(secret_val));
    assert!(!rej_disp.contains(secret_val));
    assert!(!err_dbg.contains("/secret/repo/.env"));
    assert!(!err_disp.contains("/secret/repo/.env"));
    assert!(err_disp.contains("HTTPS_PROXY"));
    assert_eq!(err.into_harness_error().code, ErrorCode::CapabilityDenied);

    // Process layer rejected for dotenv validation helpers.
    assert_eq!(
        validate_dotenv_entries(LaunchEnvironmentSource::Process, false, &[])
            .unwrap_err()
            .code,
        LaunchEnvironmentErrorCode::InvalidLayer
    );
    assert_eq!(
        parse_and_validate_dotenv_layer(
            LaunchEnvironmentSource::Process,
            &project_spec,
            LaunchEnvironmentLimits::default(),
        )
        .unwrap_err()
        .code,
        LaunchEnvironmentErrorCode::InvalidLayer
    );
    assert_eq!(
        audit_dotenv_entries(
            LaunchEnvironmentSource::UserEnv,
            true,
            &[("PATH".to_string(), "bad".to_string())],
        )
        .len(),
        1
    );
}

#[test]
fn bar_v2_limits_and_debug_redaction_hold_everywhere() {
    let secret = "SK-LIVE-SUPER-SECRET-VALUE-DO-NOT-PRINT";
    let secret_path = "/private/user/home/.env";
    let layer_input = LaunchEnvironmentLayerInput::new(
        LaunchEnvironmentSource::UserEnv,
        Some(secret_path.to_string()),
        [("DEEPSEEK_API_KEY", secret)],
    );
    let snap = create_launch_environment_snapshot(&[layer_input.clone()], LaunchPlatform::Posix)
        .unwrap();
    let entry = snap.get("DEEPSEEK_API_KEY").unwrap();
    let dotenv_spec = DotenvLayerInput {
        path: secret_path,
        content: &format!("DEEPSEEK_API_KEY={secret}\n"),
        is_home: true,
    };
    let parsed = parse_dotenv(dotenv_spec.content).unwrap();

    for dbg in [
        format!("{layer_input:?}"),
        format!("{snap:?}"),
        format!("{entry:?}"),
        format!("{dotenv_spec:?}"),
        format!("{parsed:?}"),
    ] {
        assert!(!dbg.contains(secret), "secret leaked in Debug: {dbg}");
        assert!(!dbg.contains(secret_path), "path leaked in Debug: {dbg}");
    }

    // Zero limits rejected.
    let zero_limits = LaunchEnvironmentLimits {
        max_layers: 0,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        create_launch_environment_snapshot_with_limits(&[], LaunchPlatform::Posix, zero_limits)
            .unwrap_err()
            .code,
        LaunchEnvironmentErrorCode::InvalidInput
    );

    // max_layers exceeded.
    let tiny_layers = LaunchEnvironmentLimits {
        max_layers: 1,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        create_launch_environment_snapshot_with_limits(
            &[
                LaunchEnvironmentLayerInput::process([("A", "1")]),
                LaunchEnvironmentLayerInput::new(
                    LaunchEnvironmentSource::UserEnv,
                    Some("/u".to_string()),
                    [("B", "2")],
                ),
            ],
            LaunchPlatform::Posix,
            tiny_layers,
        )
        .unwrap_err()
        .code,
        LaunchEnvironmentErrorCode::LimitExceeded
    );

    // max_entries_per_layer exceeded.
    let tiny_entries = LaunchEnvironmentLimits {
        max_entries_per_layer: 1,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        create_launch_environment_snapshot_with_limits(
            &[LaunchEnvironmentLayerInput::process([("A", "1"), ("B", "2")])],
            LaunchPlatform::Posix,
            tiny_entries,
        )
        .unwrap_err()
        .code,
        LaunchEnvironmentErrorCode::LimitExceeded
    );
    assert_eq!(
        parse_dotenv_with_limits("A=1\nB=2\n", tiny_entries)
            .unwrap_err()
            .code,
        LaunchEnvironmentErrorCode::LimitExceeded
    );

    // max_name_bytes / max_value_bytes / max_path_bytes / max_total_bytes / max_dotenv_bytes.
    let tiny_name = LaunchEnvironmentLimits {
        max_name_bytes: 3,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        parse_dotenv_with_limits("LONGNAME=1\n", tiny_name)
            .unwrap_err()
            .code,
        LaunchEnvironmentErrorCode::InputTooLarge
    );

    let tiny_val = LaunchEnvironmentLimits {
        max_value_bytes: 3,
        ..LaunchEnvironmentLimits::default()
    };
    let val_err = parse_dotenv_with_limits(&format!("K={secret}\n"), tiny_val).unwrap_err();
    assert_eq!(val_err.code, LaunchEnvironmentErrorCode::InputTooLarge);
    assert!(!val_err.to_string().contains(secret));

    let tiny_path = LaunchEnvironmentLimits {
        max_path_bytes: 4,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        create_launch_environment_snapshot_with_limits(
            &[LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::UserEnv,
                Some("/too/long/.env".to_string()),
                [("K", "1")],
            )],
            LaunchPlatform::Posix,
            tiny_path,
        )
        .unwrap_err()
        .code,
        LaunchEnvironmentErrorCode::InputTooLarge
    );

    let tiny_total = LaunchEnvironmentLimits {
        max_total_bytes: 5,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        create_launch_environment_snapshot_with_limits(
            &[LaunchEnvironmentLayerInput::process([("KEY", "123456")])],
            LaunchPlatform::Posix,
            tiny_total,
        )
        .unwrap_err()
        .code,
        LaunchEnvironmentErrorCode::LimitExceeded
    );

    let tiny_dotenv = LaunchEnvironmentLimits {
        max_dotenv_bytes: 4,
        ..LaunchEnvironmentLimits::default()
    };
    assert_eq!(
        parse_dotenv_with_limits("A=12345\n", tiny_dotenv)
            .unwrap_err()
            .code,
        LaunchEnvironmentErrorCode::InputTooLarge
    );
}
