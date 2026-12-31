use std::collections::BTreeMap;

use harness_types::{ErrorCode, JsonValue};

use crate::{
    assert_bundle_platform, assert_bundle_platform_json, declared_caps, include_filename,
    is_node_platform, is_wsl, AppBootErrorCode, HostEnvironmentFacts,
    INVALID_BUNDLE_PLATFORMS_MESSAGE, MAX_BASE_URL_BYTES, MAX_BUNDLE_PLATFORMS,
    MAX_INCLUDE_PATH_BYTES, MAX_INCLUDE_SEGMENTS, MAX_PLATFORM_BYTES, NODE_PLATFORMS,
};

fn strs(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

// ---------------------------------------------------------------------------
// Capabilities & NODE_PLATFORMS
// ---------------------------------------------------------------------------

#[test]
fn pure_logic_declares_zero_caps() {
    assert!(declared_caps().is_empty());
    assert!(crate::APP_BOOT_DECLARED_CAPS.is_empty());
}

#[test]
fn node_platforms_matches_upstream_eleven_names_verbatim() {
    assert_eq!(
        NODE_PLATFORMS,
        [
            "aix", "android", "darwin", "freebsd", "haiku", "linux", "openbsd", "sunos", "win32",
            "cygwin", "netbsd",
        ]
    );
    for name in NODE_PLATFORMS {
        assert!(is_node_platform(name));
    }
    assert!(!is_node_platform("wsl"));
    assert!(!is_node_platform("macos"));
    assert!(!is_node_platform("Darwin"));
}

// ---------------------------------------------------------------------------
// is_wsl & HostEnvironmentFacts (host-environment.spec.ts)
// ---------------------------------------------------------------------------

#[test]
fn is_wsl_matches_upstream_host_environment_spec_matrix() {
    let cases: [(&str, &[(&str, &str)], &str, bool); 7] = [
        ("win32", &[("WSL_DISTRO_NAME", "Ubuntu")], "microsoft", false),
        (
            "darwin",
            &[("WSL_INTEROP", "/run/WSL/1_interop")],
            "Darwin",
            false,
        ),
        ("linux", &[("WSL_DISTRO_NAME", "Ubuntu")], "generic", true),
        (
            "linux",
            &[("WSL_INTEROP", "/run/WSL/1_interop")],
            "generic",
            true,
        ),
        ("linux", &[], "5.15.153.1-microsoft-standard-WSL2", true),
        ("linux", &[], "4.4.0-19041-Microsoft", true),
        (
            "linux",
            &[("WSL_DISTRO_NAME", ""), ("WSL_INTEROP", "")],
            "6.8.0-generic",
            false,
        ),
    ];

    for (platform, env_pairs, os_release, expected) in cases {
        let env: BTreeMap<String, String> = env_pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        let facts = HostEnvironmentFacts::new()
            .with_platform(platform)
            .with_env(env)
            .with_os_release(os_release);
        assert_eq!(
            is_wsl(&facts),
            expected,
            "platform={platform} os_release={os_release}"
        );
    }
}

#[test]
fn is_wsl_never_reads_ambient_platform_when_omitted() {
    let facts = HostEnvironmentFacts::new()
        .with_env_var("WSL_DISTRO_NAME", "Ubuntu")
        .with_os_release("6.6.87.2-microsoft-standard-WSL2");
    assert!(!is_wsl(&facts));
}

#[test]
fn host_environment_facts_debug_redacts_env_values_and_os_release_text() {
    let facts = HostEnvironmentFacts::new()
        .with_platform("linux")
        .with_env_var("SECRET_API_KEY", "sk-sentinel-value-999")
        .with_env_var("WSL_DISTRO_NAME", "Ubuntu-Sentinel")
        .with_os_release("6.6.87.2-microsoft-sentinel");
    let rendered = format!("{facts:?}");
    assert!(rendered.contains("SECRET_API_KEY"));
    assert!(rendered.contains("WSL_DISTRO_NAME"));
    assert!(!rendered.contains("sk-sentinel-value-999"));
    assert!(!rendered.contains("Ubuntu-Sentinel"));
    assert!(!rendered.contains("microsoft-sentinel"));
}

// ---------------------------------------------------------------------------
// assert_bundle_platform (bundle-platform.spec.ts)
// ---------------------------------------------------------------------------

#[test]
fn assert_bundle_platform_admits_wsl_independently_of_linux_and_win32() {
    let wsl = HostEnvironmentFacts::new().with_os_release("6.6.87.2-microsoft-standard-WSL2");
    let linux = HostEnvironmentFacts::new().with_os_release("6.8.0-generic");

    assert!(assert_bundle_platform(Some(&strs(&["win32", "wsl"])), "linux", &wsl).is_ok());

    let err = assert_bundle_platform(Some(&strs(&["win32", "wsl"])), "linux", &linux)
        .expect_err("non-WSL linux should be rejected");
    assert_eq!(err.code, AppBootErrorCode::UnsupportedBundlePlatform);
    let detail = err
        .unsupported_bundle_platform()
        .expect("typed unsupported details");
    assert_eq!(detail.platforms, strs(&["win32", "wsl"]));
    assert_eq!(detail.platform, "linux");
    assert_eq!(
        err.message,
        "Bundle supports Host platforms win32, wsl; the DSH Host is running linux"
    );

    let err = assert_bundle_platform(Some(&strs(&["wsl"])), "win32", &wsl)
        .expect_err("win32 host must not match wsl");
    assert_eq!(err.code, AppBootErrorCode::UnsupportedBundlePlatform);

    assert!(assert_bundle_platform(Some(&strs(&["linux"])), "linux", &wsl).is_ok());

    let err = assert_bundle_platform(Some(&strs(&["win32"])), "linux", &wsl)
        .expect_err("win32-only bundle must reject linux+wsl");
    assert_eq!(err.code, AppBootErrorCode::UnsupportedBundlePlatform);
}

#[test]
fn assert_bundle_platform_overrides_facts_platform_with_explicit_platform() {
    // Even if caller sets facts.platform = Some("linux"), explicit platform="win32" wins
    // (mirrors upstream `isWsl({ ...facts, platform })`).
    let wsl_tagged_linux = HostEnvironmentFacts::new()
        .with_platform("linux")
        .with_env_var("WSL_DISTRO_NAME", "Ubuntu");
    let err = assert_bundle_platform(Some(&strs(&["wsl"])), "win32", &wsl_tagged_linux)
        .expect_err("explicit win32 platform must override facts.platform");
    assert_eq!(err.code, AppBootErrorCode::UnsupportedBundlePlatform);
}

#[test]
fn assert_bundle_platform_allows_undeclared_and_explicit_hosts() {
    let empty = HostEnvironmentFacts::new();
    for platform in ["darwin", "win32", "linux"] {
        assert!(assert_bundle_platform(None, platform, &empty).is_ok());
        assert!(assert_bundle_platform_json(None, platform, &empty).is_ok());
        assert!(assert_bundle_platform(Some(&strs(&[platform])), platform, &empty).is_ok());
        assert!(assert_bundle_platform(
            Some(&strs(&["darwin", "win32", "linux"])),
            platform,
            &empty
        )
        .is_ok());
    }
}

#[test]
fn assert_bundle_platform_rejects_macos_only_bundles_on_win32_and_linux() {
    let empty = HostEnvironmentFacts::new();
    for platform in ["win32", "linux"] {
        let err = assert_bundle_platform(Some(&strs(&["darwin"])), platform, &empty)
            .expect_err("macOS-only bundle must fail");
        assert_eq!(err.code, AppBootErrorCode::UnsupportedBundlePlatform);
        assert!(err
            .message
            .contains(&format!("the DSH Host is running {platform}")));
        assert!(err
            .to_string()
            .contains(&format!("the DSH Host is running {platform}")));

        let err2 = assert_bundle_platform(Some(&strs(&["darwin", "wsl"])), platform, &empty)
            .expect_err("darwin+wsl must fail on non-WSL host");
        let details = err2
            .unsupported_bundle_platform()
            .expect("unsupported details present");
        assert_eq!(details.platforms, strs(&["darwin", "wsl"]));
        assert_eq!(details.platform, platform);
        assert_eq!(err2.into_harness_error().code, ErrorCode::InvalidState);
    }
}

#[test]
fn assert_bundle_platform_rejects_all_malformed_metadata_from_upstream_spec() {
    let empty = HostEnvironmentFacts::new();

    // Typed slice malformed cases
    let typed_malformed: [Vec<String>; 6] = [
        vec![],
        strs(&[""]),
        strs(&["Darwin"]),
        strs(&[" darwin"]),
        strs(&["macos"]),
        strs(&["darwin", "linxu"]),
    ];
    for platforms in &typed_malformed {
        let err = assert_bundle_platform(Some(platforms), "darwin", &empty)
            .expect_err("malformed typed platforms must fail");
        assert_eq!(err.code, AppBootErrorCode::InvalidBundlePlatforms);
        assert_eq!(err.message, INVALID_BUNDLE_PLATFORMS_MESSAGE);
        assert!(err
            .message
            .starts_with("dsh.bundle.platforms must be a nonempty list"));
    }

    // Raw JSON malformed cases (exact upstream matrix)
    let json_malformed = [
        JsonValue::Null,
        JsonValue::Bool(true),
        JsonValue::String("darwin".to_string()),
        JsonValue::Array(vec![]),
        JsonValue::Array(vec![JsonValue::Int(1)]),
        JsonValue::Array(vec![JsonValue::String(String::new())]),
        JsonValue::Array(vec![JsonValue::String("Darwin".to_string())]),
        JsonValue::Array(vec![JsonValue::String(" darwin".to_string())]),
        JsonValue::Array(vec![JsonValue::String("macos".to_string())]),
        JsonValue::Array(vec![
            JsonValue::String("darwin".to_string()),
            JsonValue::String("linxu".to_string()),
        ]),
        JsonValue::Array(vec![
            JsonValue::String("darwin".to_string()),
            JsonValue::Bool(false),
        ]),
    ];
    for raw in &json_malformed {
        let err = assert_bundle_platform_json(Some(raw), "darwin", &empty)
            .expect_err("malformed JSON platforms must fail");
        assert_eq!(err.code, AppBootErrorCode::InvalidBundlePlatforms);
        assert_eq!(err.message, INVALID_BUNDLE_PLATFORMS_MESSAGE);
    }
}

#[test]
fn assert_bundle_platform_enforces_bar_v2_bounds_and_nul() {
    let empty = HostEnvironmentFacts::new();
    let too_many: Vec<String> = (0..=MAX_BUNDLE_PLATFORMS)
        .map(|_| "linux".to_string())
        .collect();
    let err = assert_bundle_platform(Some(&too_many), "linux", &empty)
        .expect_err("oversized platforms list must fail");
    assert_eq!(err.code, AppBootErrorCode::InputTooLarge);

    let huge_platform = "a".repeat(MAX_PLATFORM_BYTES + 1);
    let err = assert_bundle_platform(None, &huge_platform, &empty)
        .expect_err("oversized host platform must fail");
    assert_eq!(err.code, AppBootErrorCode::InputTooLarge);

    let err = assert_bundle_platform(None, "lin\0ux", &empty)
        .expect_err("NUL in host platform must fail");
    assert_eq!(err.code, AppBootErrorCode::ContainsNul);

    let err = assert_bundle_platform(Some(&strs(&["lin\0ux"])), "linux", &empty)
        .expect_err("NUL in platforms entry must fail");
    assert_eq!(err.code, AppBootErrorCode::ContainsNul);
}

// ---------------------------------------------------------------------------
// include_filename (include-filename.spec.ts + Node fileURLToPath boundary tests)
// ---------------------------------------------------------------------------

#[test]
fn include_filename_matches_upstream_spec_cases() {
    assert_eq!(
        include_filename("C:/config/extra.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\config\\extra.yml"
    );
    assert_eq!(
        include_filename("c:\\config\\extra.yml", "file:///D:/app/", "win32").unwrap(),
        "c:\\config\\extra.yml"
    );
    assert_eq!(
        include_filename("./extra.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/extra.yml"
    );
    assert_eq!(
        include_filename("file:///etc/extra.yml", "file:///app/", "linux").unwrap(),
        "/etc/extra.yml"
    );
    let err = include_filename("C:/config/extra.yml", "file:///app/", "linux")
        .expect_err("off Windows, C: is a non-file URL scheme");
    assert_eq!(err.code, AppBootErrorCode::UnsupportedIncludeScheme);

    assert_eq!(
        include_filename("./extra.yml", "file:///D:/app/cordis.yml", "win32").unwrap(),
        "D:\\app\\extra.yml"
    );
}

#[test]
fn include_filename_win32_drive_letter_branch_handles_normalization_and_literals() {
    assert_eq!(
        include_filename("C:/config/../other/./a.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\other\\a.yml"
    );
    assert_eq!(
        include_filename("C:/config/my file%20name.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\config\\my file%20name.yml"
    );
    assert_eq!(
        include_filename("C:/config/a#b?c.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\config\\a#b?c.yml"
    );
    assert_eq!(
        include_filename("C:/", "file:///D:/app/", "win32").unwrap(),
        "C:\\"
    );
    assert_eq!(
        include_filename("C:\\", "file:///D:/app/", "win32").unwrap(),
        "C:\\"
    );
    assert_eq!(
        include_filename("C:\\foo\\\\bar\\baz.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo\\bar\\baz.yml"
    );
    assert_eq!(
        include_filename("C:/foo/bar/", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo\\bar\\"
    );
    assert_eq!(
        include_filename("C:/foo/bar/..", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo"
    );
    assert_eq!(
        include_filename("C:/../foo.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo.yml"
    );
    assert_eq!(
        include_filename("C:/foo/bar/.", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo\\bar"
    );
    assert_eq!(
        include_filename("C:/foo/café.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\foo\\café.yml"
    );
}

#[test]
fn include_filename_win32_url_branch_handles_drive_unc_and_percent_rules() {
    assert_eq!(
        include_filename("../extra.yml", "file:///D:/app/sub/cordis.yml", "win32").unwrap(),
        "D:\\app\\extra.yml"
    );
    assert_eq!(
        include_filename("extra.yml", "file:///D:/app/", "win32").unwrap(),
        "D:\\app\\extra.yml"
    );
    // Root-relative path preserves Windows base drive letter
    assert_eq!(
        include_filename("/other.yml", "file:///D:/app/cordis.yml", "win32").unwrap(),
        "D:\\other.yml"
    );
    // Root-relative drive path overrides base drive letter
    assert_eq!(
        include_filename("/C:/a/b.yml", "file:///D:/app/cordis.yml", "win32").unwrap(),
        "C:\\a\\b.yml"
    );
    assert_eq!(
        include_filename("file:///C:/dir/my%20file.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\dir\\my file.yml"
    );
    assert_eq!(
        include_filename("file://server/share/dir/a.yml", "file:///D:/app/", "win32").unwrap(),
        "\\\\server\\share\\dir\\a.yml"
    );
    assert_eq!(
        include_filename("//server/share/a.yml", "file:///D:/app/", "win32").unwrap(),
        "\\\\server\\share\\a.yml"
    );
    assert_eq!(
        include_filename("file://server", "file:///D:/app/", "win32").unwrap(),
        "\\\\server\\"
    );
    assert_eq!(
        include_filename("file://LOCALHOST/C:/dir/a.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\dir\\a.yml"
    );
    assert_eq!(
        include_filename("file:///C:/dir/a%20b.yml?x=1#y", "file:///D:/app/", "win32").unwrap(),
        "C:\\dir\\a b.yml"
    );
    assert_eq!(
        include_filename("file:///C:/", "file:///D:/app/", "win32").unwrap(),
        "C:\\"
    );
    assert_eq!(
        include_filename("file:///C:", "file:///D:/app/", "win32").unwrap(),
        "C:"
    );
    assert_eq!(
        include_filename("file:///C%3A/a.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\a.yml"
    );
    assert_eq!(
        include_filename("file:///C|/a.yml", "file:///D:/app/", "win32").unwrap(),
        "C:\\a.yml"
    );
    assert_eq!(
        include_filename("./sub\\extra.yml", "file:///D:/app/cordis.yml", "win32").unwrap(),
        "D:\\app\\sub\\extra.yml"
    );
    assert_eq!(
        include_filename("file:///C:/a/b/..", "file:///D:/app/", "win32").unwrap(),
        "C:\\a\\"
    );
    assert_eq!(
        include_filename("./extra.yml", "file:///D:", "win32").unwrap(),
        "D:\\extra.yml"
    );

    // Rejections matching Node fileURLToPath(win32)
    for bad in [
        "file:///C:/dir/a%2Fb.yml",
        "file:///C:/dir/a%5Cb.yml",
        "file:///relative/no-drive.yml",
        "file:///C%7C/a.yml",
    ] {
        let err = include_filename(bad, "file:///D:/app/", "win32")
            .expect_err("invalid win32 file URL must fail");
        assert_eq!(err.code, AppBootErrorCode::InvalidIncludePath, "case={bad}");
    }
}

#[test]
fn include_filename_posix_url_branch_handles_resolution_percent_and_rejections() {
    assert_eq!(
        include_filename("../extra.yml", "file:///app/sub/cordis.yml", "linux").unwrap(),
        "/app/extra.yml"
    );
    assert_eq!(
        include_filename("file://localhost/etc/extra.yml", "file:///app/", "linux").unwrap(),
        "/etc/extra.yml"
    );
    assert_eq!(
        include_filename("file://LOCALHOST/etc/extra.yml", "file:///app/", "linux").unwrap(),
        "/etc/extra.yml"
    );
    assert_eq!(
        include_filename("file:///app/my%20file.yml", "file:///app/", "linux").unwrap(),
        "/app/my file.yml"
    );
    // Encoded backslash `%5C` is allowed on POSIX
    assert_eq!(
        include_filename("file:///app/a%5Cb.yml", "file:///app/", "linux").unwrap(),
        "/app/a\\b.yml"
    );
    assert_eq!(
        include_filename("file:///app/caf%C3%A9.yml", "file:///app/", "linux").unwrap(),
        "/app/café.yml"
    );
    assert_eq!(
        include_filename("./café.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/café.yml"
    );
    assert_eq!(
        include_filename("./extra.yml?q=1#frag", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/extra.yml"
    );
    assert_eq!(
        include_filename("/abs/extra.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/abs/extra.yml"
    );
    assert_eq!(
        include_filename("", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/cordis.yml"
    );
    assert_eq!(
        include_filename("?q=1", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/cordis.yml"
    );
    assert_eq!(
        include_filename("#frag", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/cordis.yml"
    );
    assert_eq!(
        include_filename("file:///", "file:///app/", "linux").unwrap(),
        "/"
    );
    assert_eq!(
        include_filename("file:///app/dir/", "file:///app/", "linux").unwrap(),
        "/app/dir/"
    );
    assert_eq!(
        include_filename("file:///app/a/b/..", "file:///app/", "linux").unwrap(),
        "/app/a/"
    );
    assert_eq!(
        include_filename("file:///app/a/b/.", "file:///app/", "linux").unwrap(),
        "/app/a/b/"
    );
    assert_eq!(
        include_filename("file:///app/%2e%2e/b.yml", "file:///app/", "linux").unwrap(),
        "/b.yml"
    );
    assert_eq!(
        include_filename("./sub\\extra.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/sub/extra.yml"
    );
    assert_eq!(
        include_filename("FILE:///app/a.yml", "file:///x/", "darwin").unwrap(),
        "/app/a.yml"
    );
    assert_eq!(
        include_filename("file:/etc/a.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/etc/a.yml"
    );
    assert_eq!(
        include_filename("file:extra.yml", "file:///app/cordis.yml", "linux").unwrap(),
        "/app/extra.yml"
    );
    assert_eq!(
        include_filename("file:///etc/a.yml", "https://example.com/app/", "linux").unwrap(),
        "/etc/a.yml"
    );

    // Non-file scheme rejections
    for (p, b) in [
        ("https://example.com/a.yml", "file:///app/"),
        ("data:text/plain,hi", "file:///app/"),
        ("./extra.yml", "https://example.com/app/"),
    ] {
        let err = include_filename(p, b, "linux").expect_err("non-file scheme must fail");
        assert_eq!(err.code, AppBootErrorCode::UnsupportedIncludeScheme);
    }

    // Invalid base URL rejections (even if path is absolute file:)
    for (p, b) in [
        ("./extra.yml", "not-a-url"),
        ("file:///etc/a.yml", "not-a-url"),
        ("./extra.yml", "https://"),
    ] {
        let err = include_filename(p, b, "linux").expect_err("invalid base URL must fail");
        assert_eq!(err.code, AppBootErrorCode::InvalidBaseUrl);
    }

    // Invalid POSIX file URL host/path/encoding rejections
    for bad in [
        "file://otherhost/etc/extra.yml",
        "//other/a.yml",
        "file:///app/a%2Fb.yml",
        "file:///app/%ZZ.yml",
        "file:///app/%2",
        "file:///app/%FF.yml",
        "file://user:pass@localhost/app/a.yml",
        "file://localhost:8080/app/a.yml",
    ] {
        let err = include_filename(bad, "file:///app/", "linux")
            .expect_err("invalid POSIX file URL must fail");
        assert_eq!(err.code, AppBootErrorCode::InvalidIncludePath, "case={bad}");
    }
}

#[test]
fn include_filename_enforces_bar_v2_bounds_nul_and_error_redaction() {
    let long_path = "a".repeat(MAX_INCLUDE_PATH_BYTES + 1);
    assert_eq!(
        include_filename(&long_path, "file:///app/", "linux")
            .unwrap_err()
            .code,
        AppBootErrorCode::InputTooLarge
    );

    let long_base = format!("file:///{}", "a".repeat(MAX_BASE_URL_BYTES));
    assert_eq!(
        include_filename("./a.yml", &long_base, "linux")
            .unwrap_err()
            .code,
        AppBootErrorCode::InputTooLarge
    );

    let many_segments = format!("file:///{}", "a/".repeat(MAX_INCLUDE_SEGMENTS + 2));
    assert_eq!(
        include_filename(&many_segments, "file:///app/", "linux")
            .unwrap_err()
            .code,
        AppBootErrorCode::InputTooLarge
    );

    // Literal NUL and percent-encoded %00 both fail closed
    for (p, b, plat) in [
        ("C:/a\0b.yml", "file:///D:/app/", "win32"),
        ("./a\0b.yml", "file:///app/", "linux"),
        ("./a.yml", "file:///app/\0/", "linux"),
        ("file:///app/a%00b.yml", "file:///app/", "linux"),
        ("file:///C:/a%00b.yml", "file:///D:/app/", "win32"),
    ] {
        let err = include_filename(p, b, plat).expect_err("NUL must be rejected");
        assert_eq!(err.code, AppBootErrorCode::ContainsNul);
    }

    // Raw URL secrets/userinfo never leak into Debug or Display
    let err = include_filename(
        "file://user:super-secret-token@localhost/app/a.yml",
        "file:///app/",
        "linux",
    )
    .expect_err("userinfo in file URL must fail");
    let dbg = format!("{err:?}");
    let disp = err.to_string();
    assert!(!dbg.contains("super-secret-token"));
    assert!(!disp.contains("super-secret-token"));
    assert_eq!(err.into_harness_error().code, ErrorCode::InvalidPath);
}
