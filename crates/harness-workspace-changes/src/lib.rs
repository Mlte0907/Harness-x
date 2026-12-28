//! `harness-workspace-changes` — Pure-`std` DeepSeek per-turn workspace change vocabulary,
//! path normalization & escape rejection, bounded numstat parsing, line comparison, whole-file
//! capture classification, git command construction / output parsing, and turn recorder state
//! machine.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/types.ts:1-108`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/paths.ts:1-109`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/numstat.ts:1-52`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/compare.ts:1-66`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/capture.ts:1-82`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/git.ts:1-354`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/recorder.ts:1-429`
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/index.ts:1-195`
//!   - `upstream/dsh/packages/util/text-detection/src/index.ts:8-18`
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/paths.spec.ts:1-70`
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/numstat.spec.ts:1-35`
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/compare.spec.ts:1-42`
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/capture.spec.ts:1-45`
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/git.spec.ts:1-300`
//!     - `upstream/dsh/packages/deliverables/workspace-changes/tests/plugin.spec.ts:57-578`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming [`TurnRecorder::dispose`] -> [`DisposedTurnRecorder`])
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     FS/Net/Process/Env/Clock/Cordis I/O; git outputs, file probes, symlink resolutions, and
//!     file texts are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (iterative Myers diff without recursion, bounded
//!     work-step/line/byte/entry/depth DoS caps, fail-closed `PathEscape` rejection, checked
//!     integer arithmetic, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`WorkspaceChangesError`]; paths, contents, diff
//!     lines, and git stdout/stderr are redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch24.yaml`)**:
//!   - Live git subprocess execution (`SubprocessRuntime`), real filesystem capture/realpath/rm
//!     I/O, Cordis plugin `apply()`, `workspaceChanges` service registration, and Session/FS
//!     waterfall event hooks are deferred to the host-wiring batch.
//!   - Pure `compare_text` replaces wall-clock `timeoutMs` with deterministic [`CompareBudget`]
//!     (`max_lines`, `max_work_steps`) so no system clock is touched while preserving the exact
//!     `coarse: true` whole-file replacement degradation semantics.
//!   - `parse_numstat` strictly rejects non-digit/negative/overflowing counts, half-binary
//!     `-\tN` records, and repo-relative paths containing `..` or leading `/` (fail-closed Bar v2),
//!     whereas upstream JS `Number(...)` would yield `NaN` on malformed numeric fields.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod capture;
pub mod compare;
pub mod error;
pub mod git;
pub mod numstat;
pub mod paths;
pub mod recorder;
pub mod types;

pub use capture::{
    classify_capture, is_binary_bytes, same_capture, sha1_hex, Capture, FileProbe,
    BINARY_PROBE_BYTES,
};
pub use compare::{compare_text, CompareBudget, Comparison, CONTEXT_LINES};
pub use error::{
    WorkspaceChangesError, WorkspaceChangesErrorCode, WORKSPACE_CHANGES_ERROR_CODES,
};
pub use git::{
    build_cat_file_blob_command, build_check_attr_filter_command, build_config_filters_command,
    build_config_local_filters_command, build_diff_trees_command, build_filter_overrides,
    build_git_command, build_gitlink_paths_command, build_ignored_paths_command,
    build_locate_workspace_command, build_ls_files_filtered_command, build_ls_tree_blob_command,
    build_renormalize_command, build_stage_all_command, build_write_tree_command,
    build_xcode_select_probe_command, check_stage_all_result, is_git_usable_on_platform,
    parse_blob_text_output, parse_diff_trees_output, parse_gitlink_paths_output,
    parse_ignored_paths_output, parse_locate_workspace_output, parse_repository_filters_local,
    parse_repository_filters_scoped, parse_tree_blob_output, parse_write_tree_output,
    select_renormalize_paths, FilterQueryOutcome, GitCommandSpec, GitLimits, GitRunResult,
    GitWorkspace, TreeBlob, MAX_FILTER_RECORDS, MAX_GIT_PATH_RECORDS, STDERR_TAIL_BYTES,
    TERMINATE_GRACE_MS,
};
pub use numstat::{parse_numstat, parse_numstat_with_limits, NumstatEntry};
pub use paths::{
    canonical_path_with_resolver, compare_display, dedup_temporary_roots, display_path_of,
    durable_path_of, is_inside, is_temporary_path, normalize_absolute_path,
    normalize_confined_relative_path, relative_posix, resolve_posix, resolve_under_root, to_posix,
};
pub use recorder::{
    decide_uncovered_captures, BaselineState, CapturedEndSide, ContentSource, DiffRefusal,
    DisposedTurnRecorder, FileSources, RecordTurnInput, ResolvedDiffSide, TurnPaths, TurnRecorder,
};
pub use types::{
    eligible_session_cwd, SessionEligibilityInput, SnapshotPair, WorkspaceChangedFile,
    WorkspaceChangesConfig, WorkspaceChangesSummary, WorkspaceDiffHunk, WorkspaceFileDiff,
    DEFAULT_DIFF_TIMEOUT_MS, DEFAULT_MAX_DIFF_LINES, DEFAULT_MAX_DIFF_WORK_STEPS,
    DEFAULT_MAX_FILES, DEFAULT_MAX_FILE_BYTES, DEFAULT_OUTPUT_MAX_BYTES, DEFAULT_TIMEOUT_MS,
    EVENT_TYPE_CHANGES, INJECT_SERVICES, JS_MAX_SAFE_INTEGER, MAX_CAPTURES_PER_TURN,
    MAX_FILES_CAP, MAX_FILE_BYTES_CAP, MAX_NUMSTAT_ENTRIES, MAX_OUTPUT_BYTES_CAP, MAX_PATH_BYTES,
    MAX_PATH_DEPTH, MAX_RECORDS_PER_SESSION, PLUGIN_NAME, SERVICE_NAME,
};

/// `harness-workspace-changes` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    #[test]
    fn declared_caps_constants_config_and_eligibility_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(PLUGIN_NAME, "workspace-changes");
        assert_eq!(SERVICE_NAME, "workspaceChanges");
        assert_eq!(EVENT_TYPE_CHANGES, "workspace/changes");
        assert_eq!(INJECT_SERVICES, ["subprocess", "fs"]);

        assert_eq!(WORKSPACE_CHANGES_ERROR_CODES.len(), 8);
        for &wire in WORKSPACE_CHANGES_ERROR_CODES {
            let parsed = WorkspaceChangesErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(WorkspaceChangesErrorCode::parse("UNKNOWN"), None);

        let cfg = WorkspaceChangesConfig::default();
        assert_eq!(cfg.timeout_ms, 3_000);
        assert_eq!(cfg.output_max_bytes, 8 * 1024 * 1024);
        assert_eq!(cfg.max_files, 500);
        assert_eq!(cfg.max_file_bytes, 2 * 1024 * 1024);
        assert_eq!(cfg.diff_timeout_ms, 100);
        assert!(cfg.validate().is_ok());

        // Rejects zero / fractional / non-finite bounds (plugin.spec.ts:346-353)
        assert_eq!(
            WorkspaceChangesConfig::from_raw_f64(3000.0, 1024.0, 0.0, 1024.0, 100.0)
                .unwrap_err()
                .code,
            WorkspaceChangesErrorCode::InvalidConfig
        );
        assert_eq!(
            WorkspaceChangesConfig::from_raw_f64(3000.0, 1024.0, 10.0, 1024.0, 1.5)
                .unwrap_err()
                .code,
            WorkspaceChangesErrorCode::InvalidConfig
        );

        // Session eligibility (plugin.spec.ts:505-523)
        assert_eq!(
            eligible_session_cwd(&SessionEligibilityInput {
                cwd: Some("/work".to_owned()),
                origin: None,
                delegation_depth: None,
            }),
            Some("/work")
        );
        assert_eq!(
            eligible_session_cwd(&SessionEligibilityInput {
                cwd: Some("/work".to_owned()),
                origin: Some("subagent".to_owned()),
                delegation_depth: Some(0),
            }),
            None
        );
        assert_eq!(
            eligible_session_cwd(&SessionEligibilityInput {
                cwd: Some("/work".to_owned()),
                origin: None,
                delegation_depth: Some(1),
            }),
            None
        );
        assert_eq!(
            eligible_session_cwd(&SessionEligibilityInput::default()),
            None
        );
    }

    #[test]
    fn paths_display_durable_canonical_temp_ordering_and_escape_rejection() {
        let cwd = "/home/u/proj/pkg";
        let root = "/home/u/proj";
        let home = "/home/u";

        // paths.spec.ts:19-26
        assert_eq!(
            display_path_of("/home/u/proj/pkg/src/a.ts", cwd, root, home).unwrap(),
            "src/a.ts"
        );
        assert_eq!(
            display_path_of("/home/u/proj/other/b.ts", cwd, root, home).unwrap(),
            "../other/b.ts"
        );
        assert_eq!(
            display_path_of("/home/u/.zshrc", cwd, root, home).unwrap(),
            "~/.zshrc"
        );
        assert_eq!(
            display_path_of("/etc/hosts", cwd, root, home).unwrap(),
            "/etc/hosts"
        );
        assert_eq!(
            display_path_of("/home/u/.zshrc", cwd, root, "").unwrap(),
            "/home/u/.zshrc"
        );

        // paths.spec.ts:28-33
        assert_eq!(
            durable_path_of("/home/u/proj/pkg/a.ts", cwd).unwrap(),
            "a.ts"
        );
        assert_eq!(
            durable_path_of("/home/u/proj/b.ts", cwd).unwrap(),
            "/home/u/proj/b.ts"
        );

        // paths.spec.ts:35-44 (temp roots & /tmp vs /tmpfoo boundary)
        let temp_roots = dedup_temporary_roots(&["/tmp"], |p| {
            if p == "/tmp" {
                Some("/private/tmp".to_owned())
            } else {
                None
            }
        })
        .unwrap();
        assert_eq!(temp_roots, vec!["/tmp", "/private/tmp"]);
        assert!(is_temporary_path("/tmp/x", &temp_roots));
        assert!(is_temporary_path("/private/tmp/x", &temp_roots));
        assert!(!is_temporary_path("/tmpfoo/x", &temp_roots));
        assert!(!is_temporary_path("/home/u/x", &temp_roots));

        // paths.spec.ts:47-60 (canonical path nearest existing ancestor walk)
        let resolver = |p: &str| -> Option<String> {
            match p {
                "/root/link/nested" => Some("/real/nested".to_owned()),
                "/root/link" => Some("/real".to_owned()),
                _ => None,
            }
        };
        assert_eq!(
            canonical_path_with_resolver("/root/link/nested/new.txt", resolver).unwrap(),
            "/real/nested/new.txt"
        );
        assert_eq!(
            canonical_path_with_resolver("/root/link/missing/deeper/new.txt", resolver).unwrap(),
            "/real/missing/deeper/new.txt"
        );
        assert_eq!(
            canonical_path_with_resolver("/definitely/missing/root/file", resolver).unwrap(),
            "/definitely/missing/root/file"
        );

        // paths.spec.ts:63-69 (display code-unit order)
        let mut items = vec!["src/b", "~/x", "../a", "/etc/h", "src/a"];
        items.sort_by(|a, b| compare_display(a, b));
        assert_eq!(items, vec!["../a", "/etc/h", "src/a", "src/b", "~/x"]);
        assert_eq!(compare_display("a", "a"), Ordering::Equal);

        // Fail-closed escape & invalid path rejections
        for bad_rel in [
            "../escape.txt",
            "a/../../escape.txt",
            "/etc/passwd",
            "C:\\secret.txt",
        ] {
            assert_eq!(
                normalize_confined_relative_path(bad_rel).unwrap_err().code,
                WorkspaceChangesErrorCode::PathEscape,
                "expected PathEscape for {bad_rel}"
            );
            assert_eq!(
                resolve_under_root("/repo", bad_rel).unwrap_err().code,
                WorkspaceChangesErrorCode::PathEscape
            );
        }
        assert_eq!(
            normalize_absolute_path("/a/../../b").unwrap_err().code,
            WorkspaceChangesErrorCode::PathEscape
        );
        assert_eq!(
            normalize_absolute_path("relative/path").unwrap_err().code,
            WorkspaceChangesErrorCode::InvalidPath
        );
        assert_eq!(
            normalize_absolute_path("/bad\0path").unwrap_err().code,
            WorkspaceChangesErrorCode::InvalidPath
        );
        assert_eq!(
            normalize_absolute_path(&"/d".repeat(MAX_PATH_DEPTH + 1))
                .unwrap_err()
                .code,
            WorkspaceChangesErrorCode::LimitExceeded
        );
    }

    #[test]
    fn numstat_parsing_matches_upstream_and_rejects_malformed_or_escaping_inputs() {
        // numstat.spec.ts:5-17
        let out = ["3\t1\tsrc/a.ts", "-\t-\timg.png", "2\t0\t", "old.txt", "new.txt", ""].join("\0");
        assert_eq!(
            parse_numstat(&out).unwrap(),
            vec![
                NumstatEntry {
                    path: "src/a.ts".to_owned(),
                    old_path: None,
                    added: 3,
                    deleted: 1,
                    binary: false,
                },
                NumstatEntry {
                    path: "img.png".to_owned(),
                    old_path: None,
                    added: 0,
                    deleted: 0,
                    binary: true,
                },
                NumstatEntry {
                    path: "new.txt".to_owned(),
                    old_path: Some("old.txt".to_owned()),
                    added: 2,
                    deleted: 0,
                    binary: false,
                },
            ]
        );
        assert_eq!(parse_numstat("").unwrap(), Vec::new());

        // Tabs inside filename & non-ASCII names (numstat.spec.ts:26-34)
        let tabbed = ["1\t0\ta\tb.txt", "2\t0\t", "旧\tx", "新\ty", ""].join("\0");
        let parsed = parse_numstat(&tabbed).unwrap();
        assert_eq!(parsed[0].path, "a\tb.txt");
        assert_eq!(parsed[1].old_path.as_deref(), Some("旧\tx"));
        assert_eq!(parsed[1].path, "新\ty");

        // Malformed, non-NUL, half-binary, non-numeric, u64 overflow
        for bad in [
            "1\t1\ta.txt",
            "garbage\0",
            "1\ta.txt\0",
            "1\t0\t\0old.txt\0",
            "-\t1\ta.txt\0",
            "abc\t1\ta.txt\0",
            "-1\t0\ta.txt\0",
            "999999999999999999999999999\t0\ta.txt\0",
        ] {
            assert_eq!(
                parse_numstat(bad).unwrap_err().code,
                WorkspaceChangesErrorCode::MalformedNumstat,
                "expected MalformedNumstat for {bad:?}"
            );
        }

        // Path escape in numstat rejected fail-closed
        assert_eq!(
            parse_numstat("1\t0\t../outside.txt\0").unwrap_err().code,
            WorkspaceChangesErrorCode::PathEscape
        );
        assert_eq!(
            parse_numstat("1\t0\t/etc/passwd\0").unwrap_err().code,
            WorkspaceChangesErrorCode::PathEscape
        );

        // Byte & entry caps
        assert_eq!(
            parse_numstat_with_limits("1\t0\ta.txt\0", 4, 10)
                .unwrap_err()
                .code,
            WorkspaceChangesErrorCode::LimitExceeded
        );
        assert_eq!(
            parse_numstat_with_limits("1\t0\ta.txt\01\t0\tb.txt\0", 100, 1)
                .unwrap_err()
                .code,
            WorkspaceChangesErrorCode::LimitExceeded
        );
    }

    #[test]
    fn compare_text_matches_upstream_hunks_edges_and_coarse_degradation() {
        let budget = CompareBudget::default();
        let before = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j"].join("\n");
        let after = ["a", "b", "c", "D", "e", "f", "g", "h", "i", "j", "k"].join("\n");

        // compare.spec.ts:7-16
        let res = compare_text(Some(&before), Some(&after), budget);
        assert!(!res.coarse);
        assert_eq!(res.added, 2);
        assert_eq!(res.deleted, 1);
        assert_eq!(
            res.hunks,
            vec![WorkspaceDiffHunk {
                old_start: 1,
                old_lines: 10,
                new_start: 1,
                new_lines: 11,
                lines: vec![
                    " a", " b", " c", "-d", "+D", " e", " f", " g", " h", " i", " j", "+k",
                ]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            }]
        );

        let far_before = format!("{before}\n{}end", "z\n".repeat(10));
        let far_after = format!("{after}\n{}END", "z\n".repeat(10));
        let far = compare_text(Some(&far_before), Some(&far_after), budget);
        let coords: Vec<(usize, usize, usize, usize)> = far
            .hunks
            .iter()
            .map(|h| (h.old_start, h.old_lines, h.new_start, h.new_lines))
            .collect();
        assert_eq!(coords, vec![(1, 13, 1, 14), (18, 4, 19, 4)]);

        // compare.spec.ts:19-25
        let created = compare_text(None, Some("x\ny\n"), budget);
        assert_eq!(created.added, 2);
        assert_eq!(created.deleted, 0);
        assert_eq!(created.hunks[0].old_start, 1);
        assert_eq!(created.hunks[0].old_lines, 0);
        assert_eq!(created.hunks[0].new_start, 1);
        assert_eq!(created.hunks[0].new_lines, 2);

        let removed = compare_text(Some("x\n"), None, budget);
        assert_eq!(removed.added, 0);
        assert_eq!(removed.deleted, 1);

        let appended = compare_text(Some("last"), Some("last\nadded"), budget);
        assert_eq!(appended.added, 1);
        assert_eq!(appended.deleted, 0);

        let identical = compare_text(Some("same\n"), Some("same\n"), budget);
        assert!(identical.hunks.is_empty());
        assert!(!identical.coarse);
        assert_eq!(compare_text(None, None, budget).hunks, Vec::new());

        // Coarse degradation when work budget exceeded (compare.spec.ts:28-40)
        let big_before = (0..200)
            .map(|i| format!("old {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let big_after = (0..200)
            .map(|i| format!("new {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let coarse = compare_text(
            Some(&big_before),
            Some(&big_after),
            CompareBudget {
                max_lines: 50_000,
                max_work_steps: 50,
            },
        );
        assert!(coarse.coarse);
        assert_eq!(coarse.added, 200);
        assert_eq!(coarse.deleted, 200);
        assert_eq!(coarse.hunks.len(), 1);
        assert_eq!(coarse.hunks[0].lines[0], "-old 0");
        assert_eq!(coarse.hunks[0].lines.last().map(String::as_str), Some("+new 199"));
    }

    #[test]
    fn capture_classification_sha1_binary_and_equality_match_upstream() {
        // FIPS 180-4 SHA-1 check
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");

        // Binary detection only probes first 8000 bytes
        assert!(is_binary_bytes(&[65, 0, 66]));
        let mut late_nul = vec![b'a'; BINARY_PROBE_BYTES + 10];
        late_nul[BINARY_PROBE_BYTES] = 0;
        assert!(!is_binary_bytes(&late_nul));

        // capture.spec.ts:14-44
        let a = classify_capture(
            &FileProbe::RegularFile {
                bytes: b"one\ntwo\n".to_vec(),
                exceeded_cap: false,
            },
            Some("/tmp/store"),
            16,
        )
        .unwrap()
        .unwrap();
        let same = classify_capture(
            &FileProbe::RegularFile {
                bytes: b"one\ntwo\n".to_vec(),
                exceeded_cap: false,
            },
            Some("/tmp/store"),
            16,
        )
        .unwrap()
        .unwrap();
        assert_eq!(a, same);
        assert!(same_capture(&a, &same));
        assert!(!a.is_binary());

        // Inclusive cap: 16 stored, 17 oversized
        let edge = classify_capture(
            &FileProbe::RegularFile {
                bytes: vec![b'y'; 16],
                exceeded_cap: false,
            },
            Some("/tmp/store"),
            16,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(edge, Capture::File { .. }));
        let big = classify_capture(
            &FileProbe::RegularFile {
                bytes: vec![b'x'; 17],
                exceeded_cap: false,
            },
            Some("/tmp/store"),
            16,
        )
        .unwrap()
        .unwrap();
        assert_eq!(big, Capture::Oversized);

        // Absent, directory (None), binary, and oversized equality rules
        assert_eq!(
            classify_capture(&FileProbe::Absent, Some("/tmp/store"), 16)
                .unwrap()
                .unwrap(),
            Capture::Absent
        );
        assert_eq!(
            classify_capture(&FileProbe::NotRegularFile, Some("/tmp/store"), 16).unwrap(),
            None
        );
        let bin = classify_capture(
            &FileProbe::RegularFile {
                bytes: vec![65, 0, 66],
                exceeded_cap: false,
            },
            Some("/tmp/store"),
            16,
        )
        .unwrap()
        .unwrap();
        assert!(bin.is_binary());
        assert!(same_capture(&Capture::Absent, &Capture::Absent));
        assert!(!same_capture(&Capture::Absent, &Capture::Oversized));
        assert!(!same_capture(&Capture::Oversized, &Capture::Oversized));
        assert!(!same_capture(&Capture::Oversized, &a));
    }

    #[test]
    fn git_command_builders_and_parsers_match_upstream_spec() {
        let limits = GitLimits {
            timeout_ms: 3_000,
            output_max_bytes: 1024 * 1024,
        };

        // Scrubbed env & core overrides (git.spec.ts:36-50)
        let cmd = build_locate_workspace_command("/usr/bin/git", "/repo/pkg", limits);
        assert_eq!(
            &cmd.argv[..5],
            &[
                "/usr/bin/git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false"
            ]
        );
        assert!(cmd.env.contains(&("GIT_CONFIG".to_owned(), None)));
        assert!(cmd
            .env
            .contains(&("GIT_CONFIG_COUNT".to_owned(), Some("0".to_owned()))));

        // Locate workspace: outside repo -> None; inside repo -> GitWorkspace with excludes
        let not_repo = GitRunResult {
            exit_code: Some(128),
            stdout: String::new(),
            stderr: "fatal: not a git repository".to_owned(),
            truncated: false,
        };
        assert_eq!(
            parse_locate_workspace_output(&not_repo, "/plain", "/tmp/s").unwrap(),
            None
        );

        let inside_repo = GitRunResult {
            exit_code: Some(0),
            stdout: "/repo\n/repo/.git\n.git/objects\n".to_owned(),
            stderr: String::new(),
            truncated: false,
        };
        let ws = parse_locate_workspace_output(&inside_repo, "/repo", "/repo/tmp/s")
            .unwrap()
            .unwrap();
        assert_eq!(ws.root, "/repo");
        assert_eq!(ws.excludes, vec!["tmp/s"]);

        // Scoped & legacy filter parsing (git.spec.ts:165-210)
        let scoped_ok = GitRunResult {
            exit_code: Some(0),
            stdout: "global\0filter.sys.clean\0local\0filter.Text.Trim.clean\0worktree\0filter.wt.process\0"
                .to_owned(),
            stderr: String::new(),
            truncated: false,
        };
        let expected_drivers: BTreeSet<String> = ["Text.Trim", "wt"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            parse_repository_filters_scoped(&scoped_ok),
            FilterQueryOutcome::Drivers(expected_drivers.clone())
        );

        // '=' in driver name fails closed -> Incomplete
        assert_eq!(
            parse_repository_filters_scoped(&GitRunResult {
                exit_code: Some(0),
                stdout: "local\0filter.a=b.clean\0".to_owned(),
                stderr: String::new(),
                truncated: false,
            }),
            FilterQueryOutcome::Incomplete
        );
        // Exit 129 -> LegacyUnsupported
        assert_eq!(
            parse_repository_filters_scoped(&GitRunResult {
                exit_code: Some(129),
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
            }),
            FilterQueryOutcome::LegacyUnsupported
        );
        // Local fallback rejects filter.* and extensions.worktreeconfig
        assert!(parse_repository_filters_local(&GitRunResult {
            exit_code: Some(0),
            stdout: "core.bare\0".to_owned(),
            stderr: String::new(),
            truncated: false,
        })
        .is_some());
        assert!(parse_repository_filters_local(&GitRunResult {
            exit_code: Some(0),
            stdout: "extensions.worktreeconfig\0".to_owned(),
            stderr: String::new(),
            truncated: false,
        })
        .is_none());

        // Renormalize path selection
        let matched = select_renormalize_paths(
            &GitRunResult {
                exit_code: Some(0),
                stdout: "a\0b\0".to_owned(),
                stderr: String::new(),
                truncated: false,
            },
            Some(&GitRunResult {
                exit_code: Some(0),
                stdout: "a\0filter\0Text.Trim\0b\0filter\0other\0".to_owned(),
                stderr: String::new(),
                truncated: false,
            }),
            &expected_drivers,
        )
        .unwrap();
        assert_eq!(matched, vec!["a"]);

        // ls-tree blob vs tree vs missing (git.spec.ts:288-305)
        let oid = "a".repeat(40);
        let blob = parse_tree_blob_output(&GitRunResult {
            exit_code: Some(0),
            stdout: format!("100644 blob {oid}      8\ta[1].txt\0"),
            stderr: String::new(),
            truncated: false,
        })
        .unwrap()
        .unwrap();
        assert_eq!(blob, TreeBlob { oid: oid.clone(), size: 8 });
        assert_eq!(
            parse_tree_blob_output(&GitRunResult {
                exit_code: Some(0),
                stdout: format!("040000 tree {oid}       -\tdir\0"),
                stderr: String::new(),
                truncated: false,
            })
            .unwrap(),
            None
        );

        // Gitlinks & ignored paths
        let links = parse_gitlink_paths_output(&GitRunResult {
            exit_code: Some(0),
            stdout: format!("100644 {oid} 0\ta.txt\0160000 {oid} 0\tsub/mod\0"),
            stderr: String::new(),
            truncated: false,
        })
        .unwrap();
        assert_eq!(links, BTreeSet::from(["sub/mod".to_owned()]));

        assert!(parse_ignored_paths_output(&GitRunResult {
            exit_code: Some(1),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
        })
        .unwrap()
        .is_empty());

        // macOS stub probe (plugin.spec.ts:547-577)
        assert!(!is_git_usable_on_platform("darwin", "/usr/bin/git", Some(1)));
        assert!(is_git_usable_on_platform("darwin", "/usr/bin/git", Some(0)));
        assert!(is_git_usable_on_platform("darwin", "/opt/homebrew/bin/git", Some(1)));
        assert!(is_git_usable_on_platform("linux", "/usr/bin/git", None));
        let xcode = build_xcode_select_probe_command("/Users/dev");
        assert_eq!(xcode.argv, vec!["/usr/bin/xcode-select", "-p"]);
    }

    #[test]
    fn recorder_state_machine_coverage_caps_superseding_and_disposal() {
        let cfg = WorkspaceChangesConfig {
            max_files: 2,
            ..WorkspaceChangesConfig::default()
        };
        let mut rec = TurnRecorder::new("/repo", cfg).unwrap();

        // Start turn 1 with git baseline, then move_to another dir (open turn keeps /repo)
        rec.start_turn(
            1,
            Some(TurnPaths {
                cwd: "/repo".to_owned(),
                home: "/home/u".to_owned(),
                temporary_roots: vec!["/tmp".to_owned()],
            }),
            BaselineState::Snapshot {
                root: "/repo".to_owned(),
                tree: "1".repeat(40),
            },
        )
        .unwrap();
        rec.move_to("/other").unwrap();
        assert_eq!(rec.current_cwd(), "/other");

        // Capture ignored .env (once!), scratch /tmp/x, gitlink /repo/sub/inner.txt, oversized file
        assert!(rec
            .record_capture("/repo/.env", Capture::Absent)
            .unwrap());
        // Second capture on same path ignored (keeps pre-first-mutation baseline)
        assert!(!rec
            .record_capture("/repo/.env", Capture::Oversized)
            .unwrap());
        assert!(rec
            .record_capture("/tmp/scratch.txt", Capture::Absent)
            .unwrap());
        assert!(rec
            .record_capture("/repo/sub/inner.txt", Capture::Absent)
            .unwrap());

        assert!(!rec.should_record_on_stopping(1)); // no tool result yet
        rec.observe_tool_result(1, 10);
        assert!(rec.should_record_on_stopping(1));
        assert!(rec.should_record_on_end(1));

        let env_after_cap = classify_capture(
            &FileProbe::RegularFile {
                bytes: b"A=1\nB=2\n".to_vec(),
                exceeded_cap: false,
            },
            None,
            1024,
        )
        .unwrap();
        let mut after_captures = BTreeMap::new();
        after_captures.insert(
            "/repo/.env".to_owned(),
            CapturedEndSide {
                capture: env_after_cap,
                text: Some("A=1\nB=2\n".to_owned()),
            },
        );
        after_captures.insert(
            "/tmp/scratch.txt".to_owned(),
            CapturedEndSide {
                capture: Some(Capture::Oversized),
                text: None,
            },
        );
        after_captures.insert(
            "/repo/sub/inner.txt".to_owned(),
            CapturedEndSide {
                capture: Some(Capture::Oversized),
                text: None,
            },
        );

        let summary = rec
            .finalize_record(
                11,
                RecordTurnInput {
                    after_tree: Some("2".repeat(40)),
                    git_diff: vec![
                        NumstatEntry {
                            path: "a.txt".to_owned(),
                            old_path: None,
                            added: 2,
                            deleted: 1,
                            binary: false,
                        },
                        NumstatEntry {
                            path: "bin.dat".to_owned(),
                            old_path: None,
                            added: 0,
                            deleted: 0,
                            binary: true,
                        },
                    ],
                    gitlinks: BTreeSet::from(["sub".to_owned()]),
                    ignored: BTreeSet::from([".env".to_owned()]),
                    before_texts: BTreeMap::new(),
                    after_captures,
                    compare_budget: CompareBudget::default(),
                },
            )
            .unwrap()
            .expect("summary emitted");

        // Total is 3 (.env, a.txt, bin.dat); scratch and gitlink excluded; max_files=2 caps list
        assert_eq!(summary.turn, 1);
        assert_eq!(summary.cwd, "/repo");
        assert_eq!(summary.total, 3);
        assert_eq!(summary.added, 4);
        assert_eq!(summary.deleted, 1);
        assert_eq!(summary.files.len(), 2);
        assert_eq!(summary.files[0].display, ".env");
        assert_eq!(summary.files[1].display, "a.txt");
        assert!(!rec.should_record_on_end(1)); // already attempted after seq 10

        // On-demand diff computes hunks for index 0 (.env) and returns None for capped index 2
        let diff0 = rec
            .compute_diff(
                11,
                0,
                ResolvedDiffSide::Absent,
                ResolvedDiffSide::Text("A=1\nB=2\n".to_owned()),
                CompareBudget::default(),
            )
            .unwrap();
        assert!(matches!(
            diff0,
            WorkspaceFileDiff::Text {
                before: false,
                after: true,
                coarse: false,
                ..
            }
        ));
        assert!(rec
            .compute_diff(
                11,
                2,
                ResolvedDiffSide::Absent,
                ResolvedDiffSide::Absent,
                CompareBudget::default(),
            )
            .is_none());

        // Steered tool result reverts all changes -> supersedes earlier in-turn summary with total=0
        rec.observe_tool_result(1, 12);
        assert!(rec.should_record_on_end(1));
        let superseded = rec
            .finalize_record(
                13,
                RecordTurnInput {
                    after_tree: Some("1".repeat(40)),
                    ..RecordTurnInput::default()
                },
            )
            .unwrap()
            .expect("empty superseding summary emitted");
        assert_eq!(superseded.total, 0);
        assert!(superseded.files.is_empty());

        // Failed baseline records nothing (plugin.spec.ts:316-328)
        rec.start_turn(
            2,
            Some(TurnPaths {
                cwd: "/other".to_owned(),
                home: String::new(),
                temporary_roots: vec![],
            }),
            BaselineState::Failed,
        )
        .unwrap();
        rec.observe_tool_result(2, 20);
        assert!(!rec.should_record_on_stopping(2));
        assert!(rec
            .finalize_record(21, RecordTurnInput::default())
            .unwrap()
            .is_none());

        // Consuming dispose clears records (Invariant #4)
        let disposed = rec.dispose();
        assert!(disposed.is_disposed());
        assert_eq!(disposed.cleared_records(), 2);
        assert!(disposed.summary(11).is_none());
    }

    #[test]
    fn overflow_non_ascii_and_full_debug_redaction() {
        // Overflow in added sum fails closed without panic
        let mut rec = TurnRecorder::new("/repo", WorkspaceChangesConfig::default()).unwrap();
        rec.start_turn(
            1,
            Some(TurnPaths {
                cwd: "/repo".to_owned(),
                home: String::new(),
                temporary_roots: vec![],
            }),
            BaselineState::Snapshot {
                root: "/repo".to_owned(),
                tree: "1".repeat(40),
            },
        )
        .unwrap();
        rec.observe_tool_result(1, 1);
        let ovf_err = rec
            .finalize_record(
                2,
                RecordTurnInput {
                    after_tree: Some("2".repeat(40)),
                    git_diff: vec![
                        NumstatEntry {
                            path: "a.txt".to_owned(),
                            old_path: None,
                            added: u64::MAX,
                            deleted: 0,
                            binary: false,
                        },
                        NumstatEntry {
                            path: "b.txt".to_owned(),
                            old_path: None,
                            added: 1,
                            deleted: 0,
                            binary: false,
                        },
                    ],
                    ..RecordTurnInput::default()
                },
            )
            .unwrap_err();
        assert_eq!(ovf_err.code, WorkspaceChangesErrorCode::LimitExceeded);

        // Full Debug redaction across public types
        let file = WorkspaceChangedFile {
            path: "/secret/SECRET_PATH_01.rs".to_owned(),
            display: "SECRET_DISP_02.rs".to_owned(),
            added: 1,
            deleted: 0,
            binary: false,
            oversized: false,
        };
        let hunk = WorkspaceDiffHunk {
            old_start: 1,
            old_lines: 1,
            new_start: 1,
            new_lines: 1,
            lines: vec!["-SECRET_LINE_03".to_owned(), "+SECRET_LINE_04".to_owned()],
        };
        let diff = WorkspaceFileDiff::Text {
            path: "/secret/SECRET_DIFF_PATH_05".to_owned(),
            display: "SECRET_DIFF_DISP_06".to_owned(),
            before: true,
            after: true,
            hunks: vec![hunk.clone()],
            coarse: false,
        };
        let summary = WorkspaceChangesSummary {
            turn: 1,
            cwd: "/secret/SECRET_CWD_07".to_owned(),
            files: vec![file.clone()],
            total: 1,
            added: 1,
            deleted: 0,
            snapshot: Some(SnapshotPair {
                before: "SECRET_TREE_08".to_owned(),
                after: "SECRET_TREE_09".to_owned(),
            }),
        };
        let num = NumstatEntry {
            path: "SECRET_NUM_10".to_owned(),
            old_path: Some("SECRET_OLD_11".to_owned()),
            added: 1,
            deleted: 0,
            binary: false,
        };
        let git_res = GitRunResult {
            exit_code: Some(0),
            stdout: "SECRET_STDOUT_12".to_owned(),
            stderr: "SECRET_STDERR_13".to_owned(),
            truncated: false,
        };
        let cap = Capture::File {
            digest: "SECRET_DIGEST_14".to_owned(),
            binary: false,
            storage_path: Some("/secret/SECRET_STORE_15".to_owned()),
        };
        let err = WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidPath,
            "SECRET_ERR_16",
            "expected",
            "found",
            "test",
            "hint",
        );

        let dbg = format!(
            "{file:?} {hunk:?} {diff:?} {summary:?} {num:?} {git_res:?} {cap:?} {rec:?} {err:?}"
        );
        for secret in [
            "SECRET_PATH_01",
            "SECRET_DISP_02",
            "SECRET_LINE_03",
            "SECRET_LINE_04",
            "SECRET_DIFF_PATH_05",
            "SECRET_DIFF_DISP_06",
            "SECRET_CWD_07",
            "SECRET_TREE_08",
            "SECRET_TREE_09",
            "SECRET_NUM_10",
            "SECRET_OLD_11",
            "SECRET_STDOUT_12",
            "SECRET_STDERR_13",
            "SECRET_DIGEST_14",
            "SECRET_STORE_15",
            "SECRET_ERR_16",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
        let _ = rec.dispose();
    }
}
