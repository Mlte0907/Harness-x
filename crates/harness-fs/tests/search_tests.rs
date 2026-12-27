//! Unit and real-`rg` integration tests for `harness-fs::search` (M2-007 & M2-008).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf, MAIN_SEPARATOR};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{MemoryToolSink, ToolExecutionRequest, ToolInput, ToolLogSink, ToolRegistry, ToolsService};
use harness_exec::{LocalSubprocess, MAX_TIMER_DELAY_MS};
use harness_fs::{
    build_glob_command, build_grep_command, classify_search_run, execute_glob, execute_grep,
    format_glob_output, format_grep_matches, format_grep_output, format_retained_grep,
    glob_description, glob_search_meta, glob_tool, grep_description, grep_search_meta, grep_tool,
    group_matches_by_file, interpret_ripgrep, parse_glob_args, parse_grep_args, parse_grep_matches,
    present_glob_call, present_glob_result, present_grep_call, present_grep_result, preview_line,
    render_glob_paths, resolve_rg_path, resolve_rg_path_with, retain_glob_paths,
    retain_grep_matches, run_ripgrep, sample_across_top_level, search_tools, search_view_from_json,
    stderr_excerpt, to_workdir_relative, try_save_formatted_result, validate_include,
    with_partial_diagnostics, GlobInput, GlobToolCaps, GrepInput, GrepMatch, GrepToolCaps, Omitted,
    RipgrepOutcome, RipgrepRun, RunRipgrepRequest, SearchError, SearchErrorCode, SearchFileMatches,
    SearchLineMatch, SearchMeta, SearchResultView, SearchRunOutcome, SearchToolConfig,
    SearchToolContext, SpillRef, SpillStoreSeam, GLOB_GUIDANCE, GLOB_GUIDANCE_ORDER,
    GLOB_GUIDANCE_RETIREMENT, GLOB_MAX_RESULTS, GLOB_PARAMETERS_SCHEMA, GLOB_VCS_EXCLUDES,
    GREP_GUIDANCE, GREP_GUIDANCE_ORDER, GREP_GUIDANCE_RETIREMENT, GREP_MAX_LINE_BYTES,
    GREP_MAX_MATCHES, GREP_PARAMETERS_SCHEMA, PARTIAL_SEARCH_NOTE, RAW_OUTPUT_MAX_BYTES,
    SEARCH_ERROR_CODES, SEARCH_GRACE_MS, SEARCH_META_MAX_BYTES, SEARCH_STDERR_MAX_BYTES,
    SEARCH_TIMEOUT_MS,
};
use harness_types::{ErrorCode, ToolCallId};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "harness-fs-search-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&full, content).unwrap();
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Resolve system `rg`; if absent, print an explicit skip reason so CI never mistakes a
/// missing binary for a real pass.
fn require_system_rg(test_name: &str) -> Option<PathBuf> {
    match resolve_rg_path(None) {
        Ok(path) => Some(path),
        Err(err) => {
            eprintln!("SKIPPED [{test_name}]: system `rg` not available ({})", err.message);
            None
        }
    }
}

#[cfg(unix)]
fn make_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

fn sep_path(posix: &str) -> String {
    posix.replace('/', &MAIN_SEPARATOR.to_string())
}

// ---------------------------------------------------------------------------
// M2-007: search-core constants, errors, classification, retention, preview
// ---------------------------------------------------------------------------

#[test]
fn search_core_constants_match_upstream() {
    assert_eq!(RAW_OUTPUT_MAX_BYTES, 20_000_000);
    assert_eq!(SEARCH_TIMEOUT_MS, 30_000);
    assert_eq!(SEARCH_STDERR_MAX_BYTES, 64 * 1024);
    assert_eq!(SEARCH_GRACE_MS, 3_000);
    assert_eq!(SEARCH_META_MAX_BYTES, 65_536);

    assert_eq!(GLOB_MAX_RESULTS, 100);
    assert_eq!(
        GLOB_VCS_EXCLUDES,
        [".git", ".svn", ".hg", ".bzr", ".jj", ".sl"]
    );
    assert_eq!(GREP_MAX_MATCHES, 250);
    assert_eq!(GREP_MAX_LINE_BYTES, 2000);
}

#[test]
fn search_error_codes_and_structured_five_fields() {
    let all = [
        SearchErrorCode::SearchInvalidPattern,
        SearchErrorCode::SearchFailed,
        SearchErrorCode::SearchRawOutputOverflow,
        SearchErrorCode::SearchAborted,
    ];
    for (code, expected) in all.iter().zip(SEARCH_ERROR_CODES.iter()) {
        assert_eq!(code.as_str(), *expected);
    }
    assert_eq!(
        SearchErrorCode::SearchInvalidPattern.to_harness_error_code(),
        ErrorCode::InvalidInput
    );
    assert_eq!(
        SearchErrorCode::SearchFailed.to_harness_error_code(),
        ErrorCode::ProcessFailed
    );
    assert_eq!(
        SearchErrorCode::SearchRawOutputOverflow.to_harness_error_code(),
        ErrorCode::ProcessFailed
    );
    assert_eq!(
        SearchErrorCode::SearchAborted.to_harness_error_code(),
        ErrorCode::ProcessFailed
    );

    let err = SearchError::new(
        SearchErrorCode::SearchInvalidPattern,
        "grep pattern rejected by ripgrep: regex parse error",
        "valid ripgrep regex",
        "unclosed group",
        "harness-fs::search::core::classify_run_failure",
        "close the group and retry",
    )
    .with_cause("exit 2");

    let rendered = err.to_string();
    assert!(rendered.contains("SEARCH_INVALID_PATTERN"));
    assert!(rendered.contains("valid ripgrep regex"));
    assert!(rendered.contains("unclosed group"));
    assert!(rendered.contains("harness-fs::search::core::classify_run_failure"));
    assert!(rendered.contains("close the group and retry"));

    let he = err.to_harness_error();
    assert_eq!(he.code, ErrorCode::InvalidInput);
    assert!(he.found.contains("SEARCH_INVALID_PATTERN"));
    assert_eq!(he.fix_hint, "close the group and retry");

    let tf = err.to_tool_failure();
    let info = tf.info.expect("tool error info present");
    assert_eq!(info.name, "SearchError");
    assert_eq!(info.code, "SEARCH_INVALID_PATTERN");
    assert_eq!(info.reason.as_deref(), Some("exit 2"));
}

#[test]
fn stderr_excerpt_and_exit_classification_and_partial_diagnostics() {
    assert_eq!(stderr_excerpt("   \n  ", false), "");
    assert_eq!(stderr_excerpt("  warn msg \n", false), "warn msg");
    assert_eq!(
        stderr_excerpt("tail of diagnostics\n", true),
        "tail of diagnostics [stderr truncated]"
    );

    // Exit 0 and exit 1 are both complete (exit 1 = no matches, NOT an error).
    let run_ok = RipgrepRun {
        stdout: String::new(),
        workdir: "/w".to_owned(),
        exit_code: 0,
        stderr: String::new(),
    };
    assert_eq!(
        classify_search_run("grep", &run_ok, 0),
        SearchRunOutcome::Complete
    );

    let run_no_match = RipgrepRun {
        stdout: String::new(),
        workdir: "/w".to_owned(),
        exit_code: 1,
        stderr: String::new(),
    };
    assert_eq!(
        classify_search_run("grep", &run_no_match, 0),
        SearchRunOutcome::Complete
    );

    // Exit 2 with bad regex -> SEARCH_INVALID_PATTERN even if found > 0.
    let run_bad_regex = RipgrepRun {
        stdout: String::new(),
        workdir: "/w".to_owned(),
        exit_code: 2,
        stderr: "rg: regex parse error:\n    (\nerror: unclosed group".to_owned(),
    };
    match classify_search_run("grep", &run_bad_regex, 5) {
        SearchRunOutcome::Fatal(err) => {
            assert_eq!(err.code, SearchErrorCode::SearchInvalidPattern);
            assert!(err.message.contains("pattern rejected by ripgrep"));
        }
        other => panic!("expected Fatal SEARCH_INVALID_PATTERN, got {other:?}"),
    }

    // Exit 2 with bad glob -> SEARCH_INVALID_PATTERN.
    let run_bad_glob = RipgrepRun {
        stdout: String::new(),
        workdir: "/w".to_owned(),
        exit_code: 2,
        stderr: "rg: error parsing glob '[': unclosed character class".to_owned(),
    };
    match classify_search_run("glob", &run_bad_glob, 0) {
        SearchRunOutcome::Fatal(err) => {
            assert_eq!(err.code, SearchErrorCode::SearchInvalidPattern);
        }
        other => panic!("expected Fatal SEARCH_INVALID_PATTERN, got {other:?}"),
    }

    // Exit 2 with permission error and found > 0 -> Partial.
    let run_partial = RipgrepRun {
        stdout: "a.ts\n".to_owned(),
        workdir: "/w".to_owned(),
        exit_code: 2,
        stderr: "rg: ./locked: Permission denied".to_owned(),
    };
    assert_eq!(
        classify_search_run("glob", &run_partial, 1),
        SearchRunOutcome::Partial {
            incomplete: "rg: ./locked: Permission denied".to_owned()
        }
    );

    // Exit 2 with found == 0 -> Fatal SEARCH_FAILED.
    match classify_search_run("glob", &run_partial, 0) {
        SearchRunOutcome::Fatal(err) => {
            assert_eq!(err.code, SearchErrorCode::SearchFailed);
            assert!(err.message.contains("exit 2"));
        }
        other => panic!("expected Fatal SEARCH_FAILED, got {other:?}"),
    }

    // Exit 3 with found > 0 -> Fatal SEARCH_FAILED (never partial).
    let run_exit3 = RipgrepRun {
        stdout: "a.ts\n".to_owned(),
        workdir: "/w".to_owned(),
        exit_code: 3,
        stderr: String::new(),
    };
    match classify_search_run("grep", &run_exit3, 1) {
        SearchRunOutcome::Fatal(err) => {
            assert_eq!(err.code, SearchErrorCode::SearchFailed);
            assert!(err.message.contains("exit 3"));
        }
        other => panic!("expected Fatal SEARCH_FAILED, got {other:?}"),
    }

    // Partial diagnostics formatting.
    assert_eq!(with_partial_diagnostics("body", None), "body");
    assert_eq!(
        with_partial_diagnostics("body", Some("")),
        format!("body\n\n{PARTIAL_SEARCH_NOTE}")
    );
    assert_eq!(
        with_partial_diagnostics("body", Some("rg: denied")),
        format!("body\n\nrg: denied\n\n{PARTIAL_SEARCH_NOTE}")
    );
}

#[test]
fn interpret_ripgrep_classifies_abort_signal_and_raw_overflow() {
    let base = RipgrepOutcome {
        exit_code: Some(0),
        signal: None,
        stdout: "ok".to_owned(),
        stdout_truncated: false,
        stderr: String::new(),
        stderr_truncated: false,
    };

    // Aborted takes precedence.
    let err = interpret_ripgrep("grep", true, &base, 100, "discarded").unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchAborted);

    // Signal kill -> SEARCH_FAILED.
    let killed = RipgrepOutcome {
        exit_code: None,
        signal: Some("SIGKILL".to_owned()),
        ..base.clone()
    };
    let err = interpret_ripgrep("grep", false, &killed, 100, "discarded").unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchFailed);
    assert!(err.message.contains("SIGKILL"));

    // Null exit without signal -> SEARCH_FAILED.
    let unknown_sig = RipgrepOutcome {
        exit_code: None,
        signal: None,
        ..base.clone()
    };
    let err = interpret_ripgrep("glob", false, &unknown_sig, 100, "discarded").unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchFailed);
    assert!(err.message.contains("(unknown)"));

    // Truncated stdout -> SEARCH_RAW_OUTPUT_OVERFLOW.
    let trunc = RipgrepOutcome {
        stdout_truncated: true,
        ..base.clone()
    };
    let err = interpret_ripgrep("glob", false, &trunc, 100, "overflowed cap").unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchRawOutputOverflow);
    assert!(err.message.contains("narrow pattern, path, or include"));

    // Untruncated stdout exceeding raw_output_max_bytes -> SEARCH_RAW_OUTPUT_OVERFLOW.
    let oversized = RipgrepOutcome {
        stdout: "x".repeat(32),
        ..base
    };
    let err = interpret_ripgrep("grep", false, &oversized, 16, "discarded").unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchRawOutputOverflow);
    assert!(err.message.contains("32 bytes"));
}

#[test]
fn preview_line_utf8_boundaries_retention_and_workdir_relative() {
    // Within budget untouched.
    assert_eq!(preview_line("short", 100), "short");
    assert_eq!(preview_line("", 0), "");

    // Multibyte UTF-8 boundary (matches upstream tools.spec.ts:1114).
    assert_eq!(preview_line("aéaéaéaé", 7), "aéaéa (line truncated)");
    // Cut landing mid 2-byte char 'é' backs up to boundary.
    assert_eq!(preview_line("aéaé", 2), "a (line truncated)");
    // Cut landing mid 3-byte CJK char '中' backs up cleanly.
    assert_eq!(preview_line("a中文", 3), "a (line truncated)");
    assert_eq!(preview_line("a中文", 4), "a中 (line truncated)");
    // Cut landing mid 4-byte emoji backs up cleanly.
    assert_eq!(preview_line("x🚀y", 4), "x (line truncated)");
    assert_eq!(preview_line("x🚀y", 5), "x🚀 (line truncated)");

    // retain_grep_matches applies both line preview and head cap.
    let matches = vec![
        GrepMatch {
            path: "a.ts".to_owned(),
            line_number: 1,
            line: "aéaéaéaé".to_owned(),
        },
        GrepMatch {
            path: "a.ts".to_owned(),
            line_number: 2,
            line: "two".to_owned(),
        },
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 3,
            line: "three".to_owned(),
        },
    ];
    let ret = retain_grep_matches(&matches, 2, 7);
    assert!(ret.truncated);
    assert_eq!(ret.seen, 3);
    assert_eq!(ret.kept, 2);
    assert_eq!(ret.omitted, Omitted::Exact(1));
    assert_eq!(ret.items[0].line, "aéaéa (line truncated)");
    assert_eq!(ret.items[1].line, "two");

    // retain_glob_paths.
    let paths: Vec<String> = vec!["a.ts".into(), "b.ts".into(), "c.ts".into()];
    let gp = retain_glob_paths(&paths, 2);
    assert!(gp.truncated);
    assert_eq!(gp.seen, 3);
    assert_eq!(gp.kept, 2);
    assert_eq!(gp.omitted, Omitted::Exact(1));
    assert_eq!(gp.items, vec!["a.ts", "b.ts"]);

    let gp_all = retain_glob_paths(&paths, 5);
    assert!(!gp_all.truncated);
    assert_eq!(gp_all.omitted, Omitted::None);

    // to_workdir_relative edge cases (matches upstream tools.spec.ts:1416-1425).
    assert_eq!(to_workdir_relative("/w/a/b.ts", "/w"), sep_path("a/b.ts"));
    assert_eq!(to_workdir_relative("/w", "/w"), ".");
    assert_eq!(to_workdir_relative("/other/b.ts", "/w"), "/other/b.ts");
    assert_eq!(
        to_workdir_relative("/w-sibling/b.ts", "/w"),
        "/w-sibling/b.ts"
    );
    assert_eq!(to_workdir_relative("rel/b.ts", "/w"), "rel/b.ts");
    assert_eq!(to_workdir_relative("/w/../up.ts", "/w"), "/w/../up.ts");
}

#[cfg(unix)]
#[test]
fn resolve_rg_path_precedence_and_missing_structured_error() {
    let tmp = TempDir::new("resolve-rg");
    let cfg_rg = tmp.write("cfg/rg", "#!/bin/sh\nexit 0\n");
    let env_rg = tmp.write("env/rg", "#!/bin/sh\nexit 0\n");
    let path_rg = tmp.write("bin/rg", "#!/bin/sh\nexit 0\n");
    let non_exec = tmp.write("non-exec/rg", "plain text");
    make_executable(&cfg_rg);
    make_executable(&env_rg);
    make_executable(&path_rg);

    let mut fake_env = BTreeMap::new();
    fake_env.insert(
        "PATH".to_owned(),
        tmp.path().join("bin").to_string_lossy().into_owned(),
    );

    // 1. Explicit config path beats env and PATH.
    let resolved = resolve_rg_path_with(
        Some(&cfg_rg),
        Some(env_rg.to_str().unwrap()),
        Some(&fake_env),
    )
    .unwrap();
    assert_eq!(resolved, cfg_rg);

    // 2. Env override beats PATH when config path is absent.
    let resolved =
        resolve_rg_path_with(None, Some(env_rg.to_str().unwrap()), Some(&fake_env)).unwrap();
    assert_eq!(resolved, env_rg);

    // 3. PATH lookup finds `rg` when both config and env are absent.
    let resolved = resolve_rg_path_with(None, None, Some(&fake_env)).unwrap();
    assert_eq!(resolved, path_rg);

    // 4. Missing rg on empty PATH -> structured SearchError, never panics.
    let empty_env = BTreeMap::new();
    let err = resolve_rg_path_with(None, None, Some(&empty_env)).unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchFailed);
    assert!(!err.expected.is_empty());
    assert!(!err.found.is_empty());
    assert!(!err.location.is_empty());
    assert!(!err.fix_hint.is_empty());

    // 5. Non-executable explicit path -> structured SearchError.
    let err = resolve_rg_path_with(Some(&non_exec), None, Some(&fake_env)).unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchFailed);
}

#[cfg(unix)]
#[test]
fn run_ripgrep_enforces_overflow_timeout_no_config_and_env_scrub() {
    let tmp = TempDir::new("run-rg-fake");
    let subproc = LocalSubprocess::new();

    // 1. Raw stdout overflow with small injected raw_output_max_bytes.
    let spam = tmp.write("spam-rg", "#!/bin/sh\nprintf '%0200d' 0\n");
    make_executable(&spam);
    let err = run_ripgrep(
        &subproc,
        &RunRipgrepRequest {
            rg_path: &spam,
            workdir: tmp.path(),
            tool_name: "grep",
            argv: &[],
            raw_output_max_bytes: 32,
            grace_ms: 500,
            stderr_max_bytes: 1024,
            timeout_ms: 5_000,
            abort: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchRawOutputOverflow);
    assert!(err.message.contains("narrow pattern, path, or include"));

    // 2. Cooperative timeout kills slow process and reports SEARCH_ABORTED.
    let slow = tmp.write("slow-rg", "#!/bin/sh\nsleep 10\n");
    make_executable(&slow);
    let start = Instant::now();
    let err = run_ripgrep(
        &subproc,
        &RunRipgrepRequest {
            rg_path: &slow,
            workdir: tmp.path(),
            tool_name: "glob",
            argv: &[],
            raw_output_max_bytes: 4096,
            grace_ms: 150,
            stderr_max_bytes: 1024,
            timeout_ms: 60,
            abort: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchAborted);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "timeout should terminate quickly, took {:?}",
        start.elapsed()
    );

    // 3. Pre-aborted flag fails before spawning.
    let pre_abort = Arc::new(AtomicBool::new(true));
    let err = run_ripgrep(
        &subproc,
        &RunRipgrepRequest {
            rg_path: &slow,
            workdir: tmp.path(),
            tool_name: "glob",
            argv: &[],
            raw_output_max_bytes: 4096,
            grace_ms: 150,
            stderr_max_bytes: 1024,
            timeout_ms: 5_000,
            abort: Some(pre_abort),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchAborted);

    // 4. --no-config is prepended and parent secret/DSH env vars are scrubbed.
    let inspect = tmp.write(
        "inspect-rg",
        "#!/bin/sh\nprintf 'FIRST=%s\\n' \"$1\"\nenv\n",
    );
    make_executable(&inspect);
    // Note: LocalSubprocess always scrubs ambient KEY/PASSWORD/SECRET/TOKEN and DSH_*.
    let run = run_ripgrep(
        &subproc,
        &RunRipgrepRequest {
            rg_path: &inspect,
            workdir: tmp.path(),
            tool_name: "grep",
            argv: &["--json".to_owned()],
            raw_output_max_bytes: 64 * 1024,
            grace_ms: 500,
            stderr_max_bytes: 1024,
            timeout_ms: 5_000,
            abort: None,
        },
    )
    .unwrap();
    assert_eq!(run.exit_code, 0);
    assert!(run.stdout.starts_with("FIRST=--no-config\n"));
    for line in run.stdout.lines().skip(1) {
        if let Some((key, _)) = line.split_once('=') {
            let upper = key.to_ascii_uppercase();
            assert!(!upper.contains("SECRET"), "leaked env key {key}");
            assert!(!upper.contains("PASSWORD"), "leaked env key {key}");
            assert!(!upper.contains("TOKEN"), "leaked env key {key}");
            assert!(!upper.contains("KEY"), "leaked env key {key}");
            assert!(!upper.starts_with("DSH_"), "leaked DSH_ env key {key}");
        }
    }
}

// ---------------------------------------------------------------------------
// M2-008: glob / grep pure logic, presentation, config validation
// ---------------------------------------------------------------------------

#[test]
fn glob_args_argv_sampling_and_formatting() {
    // Argument validation.
    assert!(parse_glob_args("  ", None).is_err());
    assert!(parse_glob_args("*.ts", Some("  ")).is_err());
    let valid = parse_glob_args("**/*.ts", Some("src")).unwrap();
    assert_eq!(valid.pattern, "**/*.ts");
    assert_eq!(valid.path.as_deref(), Some("src"));

    // Plain argv with 6 paired VCS excludes.
    let argv = build_glob_command(&GlobInput {
        pattern: "**/*.ts".to_owned(),
        path: None,
    });
    assert_eq!(
        argv,
        vec![
            "--files",
            "--glob=**/*.ts",
            "--sort=modified",
            "--no-ignore",
            "--hidden",
            "--glob=!**/.git",
            "--glob=!**/.git/**",
            "--glob=!**/.svn",
            "--glob=!**/.svn/**",
            "--glob=!**/.hg",
            "--glob=!**/.hg/**",
            "--glob=!**/.bzr",
            "--glob=!**/.bzr/**",
            "--glob=!**/.jj",
            "--glob=!**/.jj/**",
            "--glob=!**/.sl",
            "--glob=!**/.sl/**",
        ]
    );

    // Simple literal directory prefix enables pruning without `--`.
    let pruned = build_glob_command(&GlobInput {
        pattern: "packages/core/src/*.ts".to_owned(),
        path: None,
    });
    assert_eq!(
        &pruned[0..4],
        &[
            "--files",
            "--glob=!**",
            "--glob={packages,core,src}/",
            "--glob=packages/core/src/*.ts"
        ]
    );

    // Non-pruned patterns (.git, ./src, .., explicit path).
    for pat in ["*.ts", "**/*.ts", "./src/*.ts", "src/../a/*.ts", ".git/*.ts"] {
        let a = build_glob_command(&GlobInput {
            pattern: pat.to_owned(),
            path: None,
        });
        assert!(!a.iter().any(|s| s == "--glob=!**"), "unexpected prune for {pat}");
    }
    let with_path = build_glob_command(&GlobInput {
        pattern: "src/*.ts".to_owned(),
        path: Some("docs dir".to_owned()),
    });
    assert!(!with_path.iter().any(|s| s == "--glob=!**"));
    assert_eq!(&with_path[with_path.len() - 2..], &["--", "docs dir"]);

    // 8 KiB pruning argv budget edge (8170 fits = 8192 bytes; 8171 exceeds = omitted).
    let fit_pat = format!("{}/*.ts", "a".repeat(8170));
    let fit_argv = build_glob_command(&GlobInput {
        pattern: fit_pat,
        path: None,
    });
    assert!(fit_argv.iter().any(|s| s == "--glob=!**"));
    let over_pat = format!("{}/*.ts", "a".repeat(8171));
    let over_argv = build_glob_command(&GlobInput {
        pattern: over_pat,
        path: None,
    });
    assert!(!over_argv.iter().any(|s| s == "--glob=!**"));

    // Cross-top-level sampling.
    let paths: Vec<String> = ["v/a", "v/b", "v/c", "v/d", "src/e", "guide/f"]
        .into_iter()
        .map(sep_path)
        .collect();
    let sample3 = sample_across_top_level(&paths, 3, ".");
    assert_eq!(
        sample3.items,
        ["v/a", "src/e", "guide/f"]
            .into_iter()
            .map(sep_path)
            .collect::<Vec<_>>()
    );
    assert_eq!(sample3.shown, 3);
    assert_eq!(sample3.total, 3);

    let sample5 = sample_across_top_level(&paths, 5, ".");
    assert_eq!(
        sample5.items,
        ["v/a", "v/b", "v/c", "src/e", "guide/f"]
            .into_iter()
            .map(sep_path)
            .collect::<Vec<_>>()
    );

    // Explicit search root strips root prefix before grouping.
    let rooted: Vec<String> = [
        "workspace/vendor/a.ts",
        "workspace/vendor/b.ts",
        "workspace/source/c.ts",
        "workspace/guides/d.md",
    ]
    .into_iter()
    .map(sep_path)
    .collect();
    let sample_root = sample_across_top_level(&rooted, 3, "workspace");
    assert_eq!(sample_root.shown, 3);
    assert_eq!(sample_root.total, 3);
    assert_eq!(
        sample_root.items,
        [
            "workspace/vendor/a.ts",
            "workspace/source/c.ts",
            "workspace/guides/d.md"
        ]
        .into_iter()
        .map(sep_path)
        .collect::<Vec<_>>()
    );

    // Formatting: empty, fits inline, sampled with narrowing hint, unsampled mtime head, spill ref.
    let mut caps_sampled = GlobToolCaps::new(true);
    caps_sampled.max_results = 3;
    assert_eq!(render_glob_paths(&[], &caps_sampled, ".", None), "No files found");

    let six: Vec<String> = [
        "vendor/a.ts",
        "vendor/b.ts",
        "vendor/c.ts",
        "src/d.ts",
        "guide/e.md",
        "top.txt",
    ]
    .into_iter()
    .map(sep_path)
    .collect();
    let rendered = render_glob_paths(&six, &caps_sampled, ".", None);
    assert!(rendered.contains("Showing 3 of 6 paths, sampled across 3 of the 4 top-level entries"));
    assert!(rendered.contains("Narrow path to inspect a specific subtree."));
    assert!(rendered.contains("The complete result could not be saved"));

    let mut caps_head = GlobToolCaps::new(false);
    caps_head.max_results = 3;
    let rendered_head = render_glob_paths(&six, &caps_head, ".", None);
    assert!(rendered_head.starts_with(&format!(
        "{}\n{}\n{}",
        sep_path("vendor/a.ts"),
        sep_path("vendor/b.ts"),
        sep_path("vendor/c.ts")
    )));
    assert!(rendered_head.contains("(Showing 3 of 6 paths. The complete result could not be saved"));

    let spill = SpillRef {
        locator: "/spill/glob-results.txt".to_owned(),
        bytes: 42,
        retrieval_hint: "Read it.".to_owned(),
    };
    let sample_flat = sample_across_top_level(
        &["a.ts".into(), "b.ts".into(), "c.ts".into()],
        2,
        ".",
    );
    assert_eq!(
        format_glob_output(&sample_flat, 3, Some(&spill)),
        "a.ts\nb.ts\n\n(Showing 2 of 3 paths. Full sorted result stored at: /spill/glob-results.txt. Read it.)"
    );
}

#[test]
fn grep_args_include_argv_ndjson_parse_and_formatting() {
    // Argument & include validation.
    assert!(parse_grep_args("", None, None).is_err());
    // Whitespace-only pattern IS allowed (legitimate regex).
    assert_eq!(
        parse_grep_args("  ", None, Some("*.{ts,tsx}")).unwrap(),
        GrepInput {
            pattern: "  ".to_owned(),
            path: None,
            include: Some("*.{ts,tsx}".to_owned()),
        }
    );
    // Exact empty include is treated as omitted.
    assert_eq!(
        parse_grep_args("foo", None, Some("")).unwrap().include,
        None
    );
    // Blank path rejected.
    assert!(parse_grep_args("foo", Some("  "), None).is_err());
    // Invalid include forms.
    assert!(validate_include("   ").is_err());
    assert!(validate_include("!*.ts").is_err());
    assert!(validate_include("*.ts,*.js").is_err());
    assert!(validate_include("*.{ts,tsx}").is_ok());

    // Plain argv keeps hostile strings as single inert elements.
    let argv = build_grep_command(&GrepInput {
        pattern: "$(rm -rf /)".to_owned(),
        path: Some("-leading-dash".to_owned()),
        include: Some("*.{ts,tsx}".to_owned()),
    });
    assert_eq!(
        argv,
        vec![
            "--json",
            "--regexp=$(rm -rf /)",
            "--glob=*.{ts,tsx}",
            "--",
            "-leading-dash"
        ]
    );

    // NDJSON parsing: begin/end/summary skipped, CRLF stripped, non-UTF-8 bytes placeholder.
    let ndjson = [
        r#"{"type":"begin","data":{"path":{"text":"a.ts"}}}"#,
        r#"{"type":"match","data":{"path":{"text":"a.ts"},"lines":{"text":"hello\r\n"},"line_number":3,"absolute_offset":0,"submatches":[]}}"#,
        r#"{"type":"match","data":{"path":{"text":"bin.dat"},"lines":{"bytes":"AAECww=="},"line_number":4,"absolute_offset":0,"submatches":[]}}"#,
        r#"{"type":"end","data":{"path":{"text":"a.ts"}}}"#,
        r#"{"type":"summary","data":{}}"#,
    ]
    .join("\n");
    let parsed = parse_grep_matches(&ndjson).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].path, "a.ts");
    assert_eq!(parsed[0].line_number, 3);
    assert_eq!(parsed[0].line, "hello");
    assert_eq!(parsed[1].path, "bin.dat");
    assert_eq!(parsed[1].line_number, 4);
    assert_eq!(parsed[1].line, "(line is not valid UTF-8)");

    // All malformed record shapes produce SEARCH_FAILED.
    let malformed_cases = [
        "not json at all",
        "42",
        r#"{"type":"match"}"#,
        r#"{"type":"match","data":{"path":{},"lines":{"text":"x"},"line_number":1}}"#,
        r#"{"type":"match","data":{"path":"a.ts","lines":{"text":"x"},"line_number":1}}"#,
        r#"{"type":"match","data":{"path":{"text":"a.ts"},"lines":{"text":"x"}}}"#,
        r#"{"type":"match","data":{"path":{"text":"a.ts"},"line_number":1}}"#,
        r#"{"type":"match","data":{"path":{"text":"a.ts"},"lines":{},"line_number":1}}"#,
    ];
    for bad in malformed_cases {
        let err = parse_grep_matches(bad).unwrap_err();
        assert_eq!(err.code, SearchErrorCode::SearchFailed, "case: {bad}");
    }

    // Grouping & output formatting.
    let grouped = format_grep_matches(&[
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 2,
            line: "x".to_owned(),
        },
        GrepMatch {
            path: "a.ts".to_owned(),
            line_number: 1,
            line: "y".to_owned(),
        },
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 5,
            line: "z".to_owned(),
        },
    ]);
    assert_eq!(grouped, "b.ts\nLine 2: x\nLine 5: z\n\na.ts\nLine 1: y");

    // Empty / singular / truncated formatting.
    assert_eq!(
        format_retained_grep(&retain_grep_matches(&[], 10, 2000), None),
        "No matches found"
    );
    let one = vec![GrepMatch {
        path: "a.ts".to_owned(),
        line_number: 1,
        line: "hit".to_owned(),
    }];
    assert_eq!(
        format_grep_output(&retain_grep_matches(&one, 10, 2000), None),
        "Found 1 match\n\na.ts\nLine 1: hit"
    );

    let two = vec![
        one[0].clone(),
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 2,
            line: "hit2".to_owned(),
        },
    ];
    assert_eq!(
        format_grep_output(&retain_grep_matches(&two, 1, 2000), None),
        "Found 1 of 2 matches\n\na.ts\nLine 1: hit\n\n(The complete result could not be saved; narrow pattern, path, or include to see more.)"
    );
}

#[test]
fn presentation_meta_capping_call_views_and_defensive_json_narrowing() {
    // Call views.
    let gc1 = present_glob_call("**/*.ts", None);
    assert_eq!(gc1.card, "generic");
    assert_eq!(gc1.kind, "search");
    assert_eq!(gc1.title, "Glob **/*.ts");
    assert_eq!(present_glob_call("*.md", Some("docs")).title, "Glob *.md in docs");

    assert_eq!(present_grep_call("todo", None, None).title, "Grep todo");
    assert_eq!(present_grep_call("todo", None, Some("")).title, "Grep todo");
    assert_eq!(
        present_grep_call("todo", Some("src"), Some("")).title,
        "Grep todo in src"
    );
    assert_eq!(
        present_grep_call("todo", Some("src"), Some("*.ts")).title,
        "Grep todo in src (*.ts)"
    );

    // Grouping order.
    let grouped = group_matches_by_file(&[
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 2,
            line: "x".to_owned(),
        },
        GrepMatch {
            path: "a.ts".to_owned(),
            line_number: 1,
            line: "y".to_owned(),
        },
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 5,
            line: "z".to_owned(),
        },
    ]);
    assert_eq!(
        grouped,
        vec![
            SearchFileMatches {
                path: "b.ts".to_owned(),
                matches: vec![
                    SearchLineMatch {
                        line_number: 2,
                        line: "x".to_owned(),
                    },
                    SearchLineMatch {
                        line_number: 5,
                        line: "z".to_owned(),
                    },
                ],
            },
            SearchFileMatches {
                path: "a.ts".to_owned(),
                matches: vec![SearchLineMatch {
                    line_number: 1,
                    line: "y".to_owned(),
                }],
            },
        ]
    );

    // Meta byte capping drops trailing groups/paths and keeps at least 1 item.
    let big_matches = vec![
        GrepMatch {
            path: "a.ts".to_owned(),
            line_number: 1,
            line: "x".repeat(60),
        },
        GrepMatch {
            path: "b.ts".to_owned(),
            line_number: 2,
            line: "y".repeat(60),
        },
        GrepMatch {
            path: "c.ts".to_owned(),
            line_number: 3,
            line: "z".repeat(60),
        },
    ];
    let meta = grep_search_meta(&retain_grep_matches(&big_matches, 10, 2000), 260);
    match &meta {
        SearchMeta::Matches {
            files,
            truncated,
            total,
        } => {
            assert!(*truncated);
            assert_eq!(*total, 3);
            assert!(files.len() < 3);
            assert!(meta.to_json().len() <= 260);
        }
        _ => panic!("expected Matches meta"),
    }

    // Single oversized group is kept rather than returning empty card.
    let single_big = grep_search_meta(
        &retain_grep_matches(&big_matches[..1], 10, 2000),
        50,
    );
    match single_big {
        SearchMeta::Matches {
            files, truncated, ..
        } => {
            assert_eq!(files.len(), 1);
            assert!(truncated);
        }
        _ => panic!("expected Matches meta"),
    }

    // Glob meta byte capping.
    let big_paths = vec![
        format!("{}.ts", "a".repeat(100)),
        format!("{}.ts", "b".repeat(100)),
        format!("{}.ts", "c".repeat(100)),
    ];
    let gmeta = glob_search_meta(&big_paths, false, 3, 180);
    match &gmeta {
        SearchMeta::Paths {
            paths,
            truncated,
            total,
        } => {
            assert!(*truncated);
            assert_eq!(*total, 3);
            assert!(paths.len() < 3);
            assert!(gmeta.to_json().len() <= 180);
        }
        _ => panic!("expected Paths meta"),
    }

    // Round-trip JSON narrowing + zero-result cards + cross-shape rejection + malformed rejection.
    let m_json = meta.to_json();
    let g_json = gmeta.to_json();
    assert!(matches!(
        present_grep_result(false, Some(&m_json)),
        Some(SearchResultView::Matches { card: "search", .. })
    ));
    assert!(matches!(
        present_glob_result(false, Some(&g_json)),
        Some(SearchResultView::Paths { card: "search", .. })
    ));
    assert!(present_grep_result(true, Some(&m_json)).is_none());
    assert!(present_glob_result(true, Some(&g_json)).is_none());
    assert!(present_grep_result(false, Some(&g_json)).is_none());
    assert!(present_glob_result(false, Some(&m_json)).is_none());

    // Zero-result meta narrows to valid empty cards.
    assert!(matches!(
        search_view_from_json(r#"{"shape":"matches","files":[],"truncated":false,"total":0}"#),
        Some(SearchResultView::Matches { total: 0, .. })
    ));
    assert!(matches!(
        search_view_from_json(r#"{"shape":"paths","paths":[],"truncated":false,"total":0}"#),
        Some(SearchResultView::Paths { total: 0, .. })
    ));

    // Malformed payloads safely return None.
    for bad in [
        "null",
        "[]",
        "42",
        r#"{"shape":"other","truncated":false,"total":0}"#,
        r#"{"shape":"paths","paths":[1],"truncated":false,"total":1}"#,
        r#"{"shape":"matches","files":"nope","truncated":false,"total":0}"#,
        r#"{"shape":"matches","files":[{"path":"a","matches":[{"lineNumber":"1","line":"x"}]}],"truncated":false,"total":1}"#,
    ] {
        assert!(search_view_from_json(bad).is_none(), "should reject: {bad}");
    }
}

#[test]
fn config_validation_guidance_schema_and_spill_seam() {
    let valid = SearchToolConfig::new(true);
    assert!(valid.validate().is_ok());

    let mut bad = SearchToolConfig::new(true);
    bad.glob_max_results = 0;
    assert!(bad.validate().unwrap_err().message.contains("globMaxResults"));

    let mut bad = SearchToolConfig::new(true);
    bad.grep_max_matches = 0;
    assert!(bad.validate().unwrap_err().message.contains("grepMaxMatches"));

    let mut bad = SearchToolConfig::new(true);
    bad.grep_max_line_bytes = 0;
    assert!(bad.validate().unwrap_err().message.contains("grepMaxLineBytes"));

    let mut bad = SearchToolConfig::new(true);
    bad.search_meta_max_bytes = 0;
    assert!(bad
        .validate()
        .unwrap_err()
        .message
        .contains("searchMetaMaxBytes"));

    let mut bad = SearchToolConfig::new(true);
    bad.raw_output_max_bytes = 0;
    assert!(bad
        .validate()
        .unwrap_err()
        .message
        .contains("rawOutputMaxBytes"));

    let mut bad = SearchToolConfig::new(true);
    bad.grace_ms = 0;
    assert!(bad.validate().unwrap_err().message.contains("graceMs"));

    let mut bad = SearchToolConfig::new(true);
    bad.grace_ms = MAX_TIMER_DELAY_MS + 1;
    assert!(bad
        .validate()
        .unwrap_err()
        .message
        .contains(&MAX_TIMER_DELAY_MS.to_string()));

    let mut bad = SearchToolConfig::new(true);
    bad.stderr_max_bytes = 0;
    assert!(bad.validate().unwrap_err().message.contains("stderrMaxBytes"));

    let mut bad = SearchToolConfig::new(true);
    bad.timeout_ms = 0;
    assert!(bad.validate().unwrap_err().message.contains("timeoutMs"));

    // Guidance, description, schema constants.
    assert_eq!(GLOB_GUIDANCE_ORDER, "TOOL_GLOB");
    assert!(GLOB_GUIDANCE.contains("Use the glob tool"));
    assert!(GLOB_GUIDANCE_RETIREMENT.contains("no longer available"));
    assert!(GLOB_PARAMETERS_SCHEMA.contains("\"pattern\""));
    assert!(GLOB_PARAMETERS_SCHEMA.contains("\"path\""));

    assert_eq!(GREP_GUIDANCE_ORDER, "TOOL_GREP");
    assert!(GREP_GUIDANCE.contains("Use the grep tool"));
    assert!(GREP_GUIDANCE_RETIREMENT.contains("no longer available"));
    assert!(GREP_PARAMETERS_SCHEMA.contains("\"pattern\""));
    assert!(GREP_PARAMETERS_SCHEMA.contains("\"include\""));

    assert!(glob_description(&GlobToolCaps::new(true)).contains("sampled across top-level entries"));
    assert!(glob_description(&GlobToolCaps::new(false)).contains("keeps the first paths"));
    assert!(grep_description(&GrepToolCaps::default()).contains("Returns up to 250 matches"));

    // Optional spill seam defaults to None and swallows backend errors.
    assert!(try_save_formatted_result(None, "glob-results.txt", "a.ts").is_none());

    struct FailingSpill;
    impl SpillStoreSeam for FailingSpill {
        fn save_text(&self, _: &str, _: &str) -> Result<SpillRef, String> {
            Err("disk full".to_owned())
        }
    }
    assert!(try_save_formatted_result(Some(&FailingSpill), "glob-results.txt", "a.ts").is_none());
}

// ---------------------------------------------------------------------------
// M2-008: Real system `rg` integration tests (local temp dir only)
// ---------------------------------------------------------------------------

#[test]
fn real_rg_glob_discovery_vcs_excludes_sampling_and_errors() {
    let Some(_rg) = require_system_rg("real_rg_glob_discovery_vcs_excludes_sampling_and_errors")
    else {
        return;
    };

    let tmp = TempDir::new("real-glob");
    tmp.write("src/alpha.ts", "export const alpha = 1\n");
    tmp.write("src/beta.ts", "export const beta = 2\n");
    tmp.write("notes.md", "alpha\n");
    tmp.write(".hidden.ts", "export const hidden = 3\n");
    tmp.write(".git/config.ts", "never listed\n");
    tmp.write(".svn/entries.ts", "never listed\n");
    tmp.write("spaced dir/wei'rd name.ts", "const inside = true\n");
    tmp.write(".gitignore", "ignored.ts\n");
    tmp.write("ignored.ts", "still found by glob\n");

    let subproc = Arc::new(LocalSubprocess::new());
    let ctx = SearchToolContext::new(Arc::clone(&subproc), SearchToolConfig::new(true))
        .with_session_cwd(tmp.path());

    // 1. Discover .ts files including hidden & ignored, excluding .git/.svn.
    let res = execute_glob(
        &ctx,
        &GlobInput {
            pattern: "**/*.ts".to_owned(),
            path: None,
        },
    )
    .unwrap();
    assert!(res.paths.contains(&sep_path("src/alpha.ts")));
    assert!(res.paths.contains(&sep_path("src/beta.ts")));
    assert!(res.paths.contains(&".hidden.ts".to_owned()));
    assert!(res.paths.contains(&"ignored.ts".to_owned()));
    assert!(res.paths.contains(&sep_path("spaced dir/wei'rd name.ts")));
    assert!(!res.paths.iter().any(|p| p.contains(".git")));
    assert!(!res.paths.iter().any(|p| p.contains(".svn")));
    assert!(!res.paths.contains(&"notes.md".to_owned()));

    // 2. Explicit path = ".git" still excludes VCS internals via paired contents glob.
    let git_res = execute_glob(
        &ctx,
        &GlobInput {
            pattern: "*".to_owned(),
            path: Some(".git".to_owned()),
        },
    )
    .unwrap();
    assert!(git_res.paths.is_empty());
    assert_eq!(git_res.rendered, "No files found");

    // 3. No matches -> exit 1 -> "No files found" (not an error).
    let none = execute_glob(
        &ctx,
        &GlobInput {
            pattern: "*.nomatch".to_owned(),
            path: None,
        },
    )
    .unwrap();
    assert_eq!(none.rendered, "No files found");

    // 4. Over-cap truncation + cross-top-level sampling.
    tmp.write("vendor/v1.txt", "1");
    tmp.write("vendor/v2.txt", "2");
    tmp.write("vendor/v3.txt", "3");
    tmp.write("docs/d1.txt", "4");
    tmp.write("pkg/p1.txt", "5");

    let mut sampled_cfg = SearchToolConfig::new(true);
    sampled_cfg.glob_max_results = 3;
    let sampled_ctx =
        SearchToolContext::new(Arc::clone(&subproc), sampled_cfg).with_session_cwd(tmp.path());
    let capped = execute_glob(
        &sampled_ctx,
        &GlobInput {
            pattern: "**/*.txt".to_owned(),
            path: None,
        },
    )
    .unwrap();
    assert_eq!(capped.paths.len(), 5);
    assert!(capped
        .rendered
        .contains("Showing 3 of 5 paths, sampled across 3 of the 3 top-level entries"));
    match &capped.meta {
        SearchMeta::Paths {
            paths,
            truncated,
            total,
        } => {
            assert_eq!(paths.len(), 3);
            assert!(*truncated);
            assert_eq!(*total, 5);
        }
        _ => panic!("expected Paths meta"),
    }

    // 5. Invalid glob -> SEARCH_INVALID_PATTERN.
    let err = execute_glob(
        &ctx,
        &GlobInput {
            pattern: "[".to_owned(),
            path: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, SearchErrorCode::SearchInvalidPattern);

    // 6. Confined root rejects escape outside workspace.
    let confined_ctx = ctx.clone().with_confined_root(tmp.path());
    let esc_err = execute_glob(
        &confined_ctx,
        &GlobInput {
            pattern: "*".to_owned(),
            path: Some("..".to_owned()),
        },
    )
    .unwrap_err();
    assert_eq!(esc_err.code, SearchErrorCode::SearchFailed);
    assert!(esc_err.message.contains("escapes confined_root"));
}

#[test]
fn real_rg_grep_grouping_include_inert_hostile_and_errors() {
    let Some(_rg) = require_system_rg("real_rg_grep_grouping_include_inert_hostile_and_errors")
    else {
        return;
    };

    let tmp = TempDir::new("real-grep");
    tmp.write(
        "src/alpha.ts",
        "export const alpha = 1\n// TODO: refit alpha\n",
    );
    tmp.write("src/beta.ts", "export const beta = 2\n");
    tmp.write("notes.md", "alpha appears here too\n");
    tmp.write("dashes.txt", "value --flag value\n");

    let subproc = Arc::new(LocalSubprocess::new());
    let ctx = SearchToolContext::new(Arc::clone(&subproc), SearchToolConfig::new(true))
        .with_session_cwd(tmp.path());

    // 1. Grouped hits across files.
    let res = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "alpha".to_owned(),
            path: None,
            include: None,
        },
    )
    .unwrap();
    assert_eq!(res.matches.len(), 3);
    assert!(res.rendered.starts_with("Found 3 matches\n\n"));
    assert!(res.rendered.contains(&format!(
        "{}\nLine 1: export const alpha = 1\nLine 2: // TODO: refit alpha",
        sep_path("src/alpha.ts")
    )));
    assert!(res
        .rendered
        .contains("notes.md\nLine 1: alpha appears here too"));

    // 2. Include filter restricts to *.ts.
    let filtered = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "alpha".to_owned(),
            path: Some(".".to_owned()),
            include: Some("*.ts".to_owned()),
        },
    )
    .unwrap();
    assert_eq!(filtered.matches.len(), 2);
    assert!(filtered.rendered.contains("alpha.ts"));
    assert!(!filtered.rendered.contains("notes.md"));

    // 3. Leading-dash pattern works cleanly via --regexp=...
    let dash = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "--flag".to_owned(),
            path: Some("dashes.txt".to_owned()),
            include: None,
        },
    )
    .unwrap();
    assert_eq!(
        dash.rendered,
        "Found 1 match\n\ndashes.txt\nLine 1: value --flag value"
    );

    // 4. No matches -> exit 1 -> "No matches found" (not an error).
    let none = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "does_not_exist_anywhere".to_owned(),
            path: None,
            include: None,
        },
    )
    .unwrap();
    assert_eq!(none.rendered, "No matches found");
    assert!(none.matches.is_empty());

    // 5. Hostile shell-injection pattern stays completely inert (argv direct, no shell).
    let canary = tmp.path().join("pwned");
    let hostile = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "$(touch pwned)".to_owned(),
            path: None,
            include: None,
        },
    )
    .unwrap();
    assert_eq!(hostile.rendered, "No matches found");
    assert!(!canary.exists(), "hostile pattern must not execute shell");

    // 6. Bad regex -> SEARCH_INVALID_PATTERN.
    let bad = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "(unclosed".to_owned(),
            path: None,
            include: None,
        },
    )
    .unwrap_err();
    assert_eq!(bad.code, SearchErrorCode::SearchInvalidPattern);

    // 7. Missing target path -> SEARCH_FAILED.
    let missing = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "alpha".to_owned(),
            path: Some("no-such-dir".to_owned()),
            include: None,
        },
    )
    .unwrap_err();
    assert_eq!(missing.code, SearchErrorCode::SearchFailed);

    // 8. Raw output overflow on real rg with tiny raw_output_max_bytes.
    let mut tiny_cfg = SearchToolConfig::new(true);
    tiny_cfg.raw_output_max_bytes = 16;
    let tiny_ctx =
        SearchToolContext::new(Arc::clone(&subproc), tiny_cfg).with_session_cwd(tmp.path());
    let overflow = execute_grep(
        &tiny_ctx,
        &GrepInput {
            pattern: "alpha".to_owned(),
            path: None,
            include: None,
        },
    )
    .unwrap_err();
    assert_eq!(overflow.code, SearchErrorCode::SearchRawOutputOverflow);
}

#[cfg(unix)]
#[test]
fn real_rg_grep_partial_result_on_unreadable_file() {
    use std::os::unix::fs::PermissionsExt;

    let Some(_rg) = require_system_rg("real_rg_grep_partial_result_on_unreadable_file") else {
        return;
    };

    // Root bypasses mode 0o000 read permissions, so skip if running as uid 0.
    let tmp = TempDir::new("real-partial");
    tmp.write("readable.txt", "needle in the readable file\n");
    let unreadable = tmp.write("unreadable.txt", "needle in the unreadable file\n");
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

    // Verify chmod 000 actually blocks reads for this user (not root).
    let is_unreadable = fs::read_to_string(&unreadable).is_err();
    if !is_unreadable {
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();
        eprintln!("SKIPPED [real_rg_grep_partial_result_on_unreadable_file]: current uid can read mode 000 files");
        return;
    }

    let subproc = Arc::new(LocalSubprocess::new());
    let ctx = SearchToolContext::new(subproc, SearchToolConfig::new(true))
        .with_session_cwd(tmp.path());

    let res = execute_grep(
        &ctx,
        &GrepInput {
            pattern: "needle".to_owned(),
            path: None,
            include: None,
        },
    );

    // Restore permissions before assertions so TempDir cleanup always succeeds.
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644)).unwrap();

    let outcome = res.expect("partial grep should keep readable matches");
    assert_eq!(outcome.matches.len(), 1);
    assert_eq!(outcome.matches[0].path, "readable.txt");
    assert!(outcome.incomplete.is_some());
    assert!(outcome.rendered.ends_with(PARTIAL_SEARCH_NOTE));
    assert!(outcome
        .rendered
        .contains("readable.txt\nLine 1: needle in the readable file"));
}

#[cfg(unix)]
#[test]
fn execute_glob_and_grep_partial_exit2_end_to_end() {
    let tmp = TempDir::new("partial-e2e");
    let subproc = Arc::new(LocalSubprocess::new());

    // Scripted rg emitting valid glob paths + stderr + exit 2.
    let partial_glob_rg = tmp.write(
        "partial-glob-rg",
        "#!/bin/sh\nprintf 'a.ts\\nsub/b.ts\\n'\nprintf 'rg: ./locked: Permission denied (os error 13)\\n' >&2\nexit 2\n",
    );
    make_executable(&partial_glob_rg);

    let mut gcfg = SearchToolConfig::new(true);
    gcfg.rg_path = Some(partial_glob_rg);
    let gctx = SearchToolContext::new(Arc::clone(&subproc), gcfg).with_session_cwd(tmp.path());
    let g_out = execute_glob(
        &gctx,
        &GlobInput {
            pattern: "*.ts".to_owned(),
            path: None,
        },
    )
    .expect("partial glob with hits should succeed");
    assert_eq!(g_out.paths, vec!["a.ts", "sub/b.ts"]);
    assert_eq!(
        g_out.incomplete.as_deref(),
        Some("rg: ./locked: Permission denied (os error 13)")
    );
    assert!(g_out.rendered.ends_with(PARTIAL_SEARCH_NOTE));
    assert!(g_out.rendered.contains("Permission denied"));

    // Scripted rg emitting valid --json match + stderr + exit 2.
    let partial_grep_rg = tmp.write(
        "partial-grep-rg",
        "#!/bin/sh\nprintf '%s\\n' '{\"type\":\"match\",\"data\":{\"path\":{\"text\":\"a.ts\"},\"lines\":{\"text\":\"needle\\n\"},\"line_number\":1}}'\nprintf '%s\\n' 'rg: ./locked: Permission denied (os error 13)' >&2\nexit 2\n",
    );
    make_executable(&partial_grep_rg);

    let mut rcfg = SearchToolConfig::new(true);
    rcfg.rg_path = Some(partial_grep_rg);
    let rctx = SearchToolContext::new(Arc::clone(&subproc), rcfg).with_session_cwd(tmp.path());
    let r_out = execute_grep(
        &rctx,
        &GrepInput {
            pattern: "needle".to_owned(),
            path: None,
            include: None,
        },
    )
    .expect("partial grep with hits should succeed");
    assert_eq!(r_out.matches.len(), 1);
    assert_eq!(r_out.matches[0].path, "a.ts");
    assert_eq!(
        r_out.incomplete.as_deref(),
        Some("rg: ./locked: Permission denied (os error 13)")
    );
    assert!(r_out.rendered.contains("Found 1 match\n\na.ts\nLine 1: needle"));
    assert!(r_out.rendered.ends_with(PARTIAL_SEARCH_NOTE));
}

#[test]
fn tool_definitions_enforce_cap_fs_validate_json_args_and_dispatch() {
    let Some(_rg) =
        require_system_rg("tool_definitions_enforce_cap_fs_validate_json_args_and_dispatch")
    else {
        return;
    };

    let tmp = TempDir::new("search-dispatch");
    tmp.write("hello.rs", "fn greet() { println!(\"hello\"); }\n");

    let subproc = Arc::new(LocalSubprocess::new());
    let ctx = SearchToolContext::new(subproc, SearchToolConfig::new(true))
        .with_session_cwd(tmp.path());

    // Individual constructors & suite constructor declare [Cap::Fs].
    let g_tool = glob_tool(ctx.clone()).unwrap();
    let r_tool = grep_tool(ctx.clone()).unwrap();
    assert_eq!(g_tool.name(), "glob");
    assert_eq!(r_tool.name(), "grep");
    assert_eq!(g_tool.declared_caps(), &[Cap::Fs]);
    assert_eq!(r_tool.declared_caps(), &[Cap::Fs]);

    let tools = search_tools(ctx).unwrap();
    assert_eq!(tools.len(), 2);
    for t in &tools {
        assert_eq!(t.declared_caps(), &[Cap::Fs]);
    }

    let sink = Arc::new(MemoryToolSink::new());
    let sink_dyn: Arc<dyn ToolLogSink> = sink.clone();
    let svc = ToolsService::new(sink_dyn);
    let mut disposables = Vec::new();
    for t in tools {
        disposables.push(svc.register(t).unwrap());
    }

    // Without Cap::Fs, ToolsService denies both tools (Invariant #2).
    let deny_gate = CapabilityGate::deny_all("search-test");
    let req_glob = ToolExecutionRequest::new(
        ToolCallId::new("call-glob-1").unwrap(),
        "glob",
        ToolInput::Text(r#"{"pattern":"*.rs"}"#.to_owned()),
    );
    let denied = svc.dispatch(&req_glob, &deny_gate).unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);

    // With Cap::Fs granted, glob and grep execute cleanly and log to MemoryToolSink (Invariant #1).
    let allow_gate =
        CapabilityGate::from_grants("search-test", [Grant::new(vec!["test".to_owned()], [Cap::Fs])]);

    let glob_out = svc.dispatch(&req_glob, &allow_gate).unwrap();
    assert!(glob_out.is_success());
    assert_eq!(glob_out.content()[0], "hello.rs");

    let req_grep = ToolExecutionRequest::new(
        ToolCallId::new("call-grep-1").unwrap(),
        "grep",
        ToolInput::Text(r#"{"pattern":"greet","include":"*.rs"}"#.to_owned()),
    );
    let grep_out = svc.dispatch(&req_grep, &allow_gate).unwrap();
    assert!(grep_out.is_success());
    assert!(grep_out.content()[0].contains("Found 1 match"));
    assert!(grep_out.content()[0].contains("hello.rs\nLine 1: fn greet()"));

    // Strict JSON arg type validation rejects non-strings and null include before spawning.
    for bad_json in [
        r#"{}"#,
        r#"{"pattern":1}"#,
        r#"{"pattern":"x","include":null}"#,
        r#"{"pattern":"x","include":false}"#,
        r#"{"pattern":"x","include":[]}"#,
        r#"{"pattern":"x","path":123}"#,
    ] {
        let bad_req = ToolExecutionRequest::new(
            ToolCallId::new("call-bad").unwrap(),
            "grep",
            ToolInput::Text(bad_json.to_owned()),
        );
        let res = svc.dispatch(&bad_req, &allow_gate).unwrap();
        assert!(res.is_error(), "expected failure for {bad_json}");
        let info = res
            .as_failure()
            .unwrap()
            .error
            .info
            .as_ref()
            .expect("ToolErrorInfo present");
        assert_eq!(info.name, "ToolArgsError");
        assert_eq!(info.code, "INVALID_ARGS");
    }

    assert!(sink.records().len() >= 3);
    drop(disposables);
}
