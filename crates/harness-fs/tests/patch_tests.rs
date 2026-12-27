//! Comprehensive tests for `harness-fs` covering cards M2-005 (`fs-patch` +
//! `patch_text` + `move_file` hunks) and M2-006 (`apply_patch` executor & tool).
//!
//! Uses only local temporary directories; performs zero network I/O.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{MemoryToolSink, ToolExecutionRequest, ToolInput, ToolRegistry, ToolsService};
use harness_fs::{
    apply_hunks, apply_patch_tool, execute_patch, execute_read, parse_patch,
    patch_presentation_meta, patch_stopped, patch_tool_value, present_patch_call,
    present_patch_result, render_patch, ApplyHunksResult, FileDiff, FileSystem, FsByteRange,
    FsDeleteOutcome, FsDirEntry, FsEditOutcome, FsEditRequest, FsError, FsErrorCode, FsInfo,
    FsMoveOptions, FsMoveOutcome, FsMoveSourceFailure, FsMoveSourceRemoval, FsObservation,
    FsObservationOwner, FsPathInfo, FsResolveOptions, FsTarget, FsToolContext, FsVersion,
    FsWriteBytesOutcome, FsWriteIntent, FsWriteOperation, FsWriteOutcome, HunkApplyFailure,
    HunkFailureStage, LocalFileSystem, LocalFileSystemConfig, ObservedStateGate,
    PatchExecutionReport, PatchExecutionRequest, PatchFailureCode, PatchHunk, PatchLocation,
    PatchOperation, PatchOperationKind, PatchOperationOutcome, PatchToolOperationStatus, ReadInput,
    TextChunkStream, APPLY_PATCH_DESCRIPTION, APPLY_PATCH_GUIDANCE,
};
use harness_types::ToolCallId;

static PATCH_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = PATCH_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("harness-patch-{label}-{pid}-{nanos}-{seq}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn wrap_patch(lines: &[&str]) -> String {
    let mut all = Vec::with_capacity(lines.len() + 2);
    all.push("*** Begin Patch");
    all.extend_from_slice(lines);
    all.push("*** End Patch");
    all.join("\n")
}

fn update_hunks(body: &[&str]) -> Vec<PatchHunk> {
    let mut lines = vec!["*** Update File: a"];
    lines.extend_from_slice(body);
    let ops = parse_patch(&wrap_patch(&lines)).expect("parse update hunks");
    match ops.into_iter().next() {
        Some(PatchOperation::Update { hunks, .. }) => hunks,
        other => panic!("expected update op, got {other:?}"),
    }
}

fn local_fs(dir: &Path) -> LocalFileSystem {
    LocalFileSystem::new(LocalFileSystemConfig::new(dir)).expect("create LocalFileSystem")
}

fn setup_ctx(dir: &Path) -> (FsToolContext, Arc<ObservedStateGate>, FsObservationOwner) {
    let fs_arc = Arc::new(local_fs(dir));
    let policy = Arc::new(ObservedStateGate::new());
    let owner = FsObservationOwner::new("patch-session").unwrap();
    let ctx = FsToolContext::new(fs_arc)
        .with_policy(Arc::clone(&policy))
        .with_owner(owner.clone());
    (ctx, policy, owner)
}

fn seed_observed(ctx: &FsToolContext, rel_path: &str, content: &str) {
    let target = ctx
        .fs
        .resolve(rel_path, &ctx.resolve_options())
        .expect("resolve seed");
    if let Some(parent) = Path::new(&ctx.fs.process_path(&target)).parent() {
        fs::create_dir_all(parent).expect("create seed parent");
    }
    fs::write(ctx.fs.process_path(&target), content).expect("write seed");
    execute_read(
        ctx,
        &ReadInput {
            file_path: rel_path.to_owned(),
            offset: 1,
            limit: 2000,
        },
    )
    .expect("read seed");
}

// =========================================================================
// M2-005: parse_patch — valid operations, wrappers, line endings, Unicode
// =========================================================================

#[test]
fn parse_patch_handles_all_four_operations_move_eof_and_wrappers() {
    let input = wrap_patch(&[
        "*** Add File: dir/a.txt",
        "+hello",
        "+",
        "*** Update File: dir/a.txt",
        "*** Move to: dir/b.txt",
        "@@ hello",
        "-hello",
        "+hi",
        "+there",
        " same",
        "-same",
        "+same",
        "@@",
        " last",
        "+tail",
        "*** End of File",
        "*** Delete File: /tmp/obsolete",
        "*** Add File: dir/a.txt",
    ]);

    let ops = parse_patch(&input).unwrap();
    assert_eq!(
        ops,
        vec![
            PatchOperation::Add {
                path: "dir/a.txt".to_owned(),
                line_number: 2,
                content: "hello\n\n".to_owned(),
            },
            PatchOperation::Update {
                path: "dir/a.txt".to_owned(),
                line_number: 5,
                move_to: Some("dir/b.txt".to_owned()),
                hunks: vec![
                    PatchHunk {
                        line_number: 7,
                        context: Some("hello".to_owned()),
                        old_lines: vec!["hello".to_owned(), "same".to_owned(), "same".to_owned()],
                        new_lines: vec![
                            "hi".to_owned(),
                            "there".to_owned(),
                            "same".to_owned(),
                            "same".to_owned(),
                        ],
                        is_end_of_file: false,
                    },
                    PatchHunk {
                        line_number: 14,
                        context: None,
                        old_lines: vec!["last".to_owned()],
                        new_lines: vec!["last".to_owned(), "tail".to_owned()],
                        is_end_of_file: true,
                    },
                ],
            },
            PatchOperation::Delete {
                path: "/tmp/obsolete".to_owned(),
                line_number: 18,
            },
            PatchOperation::Add {
                path: "dir/a.txt".to_owned(),
                line_number: 19,
                content: String::new(),
            },
        ]
    );

    // Empty patch returns empty Vec.
    assert_eq!(parse_patch(&wrap_patch(&[])).unwrap(), vec![]);

    // Literal heredoc wrappers (`<<EOF`, `<<'EOF'`, `<<"EOF"`) unwrap with original line numbers.
    for wrapper in ["<<EOF", "<<'EOF'", "<<\"EOF\""] {
        let wrapped = format!(
            "\n{wrapper}\n{}\nEOF\n",
            wrap_patch(&["*** Add File: literal.txt", "+$HOME `raw`"])
        );
        assert_eq!(
            parse_patch(&wrapped).unwrap(),
            vec![PatchOperation::Add {
                path: "literal.txt".to_owned(),
                line_number: 4,
                content: "$HOME `raw`\n".to_owned(),
            }]
        );
    }

    // CRLF and CRCRLF line endings normalize cleanly.
    for nl in ["\n", "\r\n", "\r\r\n"] {
        let raw = wrap_patch(&["*** Add File: a", "+a", "+b"]).replace('\n', nl);
        assert_eq!(
            parse_patch(&raw).unwrap(),
            vec![PatchOperation::Add {
                path: "a".to_owned(),
                line_number: 2,
                content: "a\nb\n".to_owned(),
            }]
        );
    }

    // Indented patch markers inside update mode stay context lines, and bare empty line is context.
    let indented = wrap_patch(&[
        "*** Update File: a",
        " *** End Patch",
        " *** Add File: b",
        "",
        "@@ anchor  ",
        "+c",
    ]);
    let ops = parse_patch(&indented).unwrap();
    assert_eq!(
        ops,
        vec![PatchOperation::Update {
            path: "a".to_owned(),
            line_number: 2,
            move_to: None,
            hunks: vec![
                PatchHunk {
                    line_number: 3,
                    context: None,
                    old_lines: vec![
                        "*** End Patch".to_owned(),
                        "*** Add File: b".to_owned(),
                        String::new(),
                    ],
                    new_lines: vec![
                        "*** End Patch".to_owned(),
                        "*** Add File: b".to_owned(),
                        String::new(),
                    ],
                    is_end_of_file: false,
                },
                PatchHunk {
                    line_number: 6,
                    context: Some("anchor".to_owned()),
                    old_lines: vec![],
                    new_lines: vec!["c".to_owned()],
                    is_end_of_file: false,
                },
            ],
        }]
    );

    // Unicode White_Space trimmed around markers while BOM and content whitespace preserved.
    let uni = "\u{0085}*** Begin Patch\u{3000}\n\u{00A0}*** Update File: a\u{2003}\n*** Move to: b\u{3000}\n@@ anchor\u{FEFF}\u{2003}\n+\u{00A0}🙂\u{FEFF}\u{00A0}\n*** End Patch\u{0085}";
    let ops = parse_patch(uni).unwrap();
    assert_eq!(
        ops,
        vec![PatchOperation::Update {
            path: "a".to_owned(),
            line_number: 2,
            move_to: Some("b".to_owned()),
            hunks: vec![PatchHunk {
                line_number: 4,
                context: Some("anchor\u{FEFF}".to_owned()),
                old_lines: vec![],
                new_lines: vec!["\u{00A0}🙂\u{FEFF}\u{00A0}".to_owned()],
                is_end_of_file: false,
            }],
        }]
    );

    // Blank lines after EOF followed by a new hunk or file header.
    let after_eof = wrap_patch(&[
        "*** Update File: a",
        "@@",
        "-a",
        "+b",
        "*** End of File",
        "",
        " \t",
        "@@ next",
        "+c",
        "*** End of File",
        "*** Delete File: b",
    ]);
    let ops = parse_patch(&after_eof).unwrap();
    assert_eq!(ops.len(), 2);
}

#[test]
fn parse_patch_rejects_malformed_inputs_with_structured_line_numbers() {
    let cases: &[(&str, usize, &str)] = &[
        // 1. Missing Begin Patch / BOM before Begin / whitespace-only
        ("", 1, "Begin Patch"),
        (" \t\u{0085}\n\u{3000}", 2, "Begin Patch"),
        ("not a patch", 1, "Begin Patch"),
        ("\u{FEFF}*** Begin Patch\n*** End Patch", 1, "Begin Patch"),
        // 2. Missing End Patch
        ("*** Begin Patch", 1, "End Patch"),
        ("*** Begin Patch\n*** Add File: a\n+x", 3, "End Patch"),
        // 3. Unknown directive / blank path / Add non-+ line / bare line outside hunk
        ("*** Begin Patch\n*** Unknown: a\n*** End Patch", 2, "header"),
        ("*** Begin Patch\n*** Add File: \n*** End Patch", 2, "header"),
        ("*** Begin Patch\n*** Add File: a\nunprefixed\n*** End Patch", 3, "header"),
        ("*** Begin Patch\n*** Delete File: a\n+content\n*** End Patch", 3, "header"),
        ("*** Begin Patch\n*** Move to: b\n*** End Patch", 2, "header"),
        // 4. Empty update / empty hunk / malformed update lines / post-EOF non-@@
        ("*** Begin Patch\n*** Update File: a\n*** End Patch", 2, "requires at least one hunk"),
        ("*** Begin Patch\n*** Update File: a\n*** Move to: b\n*** End Patch", 2, "requires at least one hunk"),
        ("*** Begin Patch\n*** Update File: a\n@@\n*** End Patch", 4, "must contain"),
        ("*** Begin Patch\n*** Update File: a\n@@\n@@ next\n*** End Patch", 4, "must contain"),
        ("*** Begin Patch\n*** Update File: a\n@@\n*** End of File\n*** End Patch", 4, "must contain"),
        ("*** Begin Patch\n*** Update File: a\nunprefixed\n*** End Patch", 3, "context"),
        ("*** Begin Patch\n*** Update File: a\n+a\n*** End of File\n+b\n*** End Patch", 5, "Expected '@@'"),
        // 5. Trailing content after End Patch / unsupported Environment ID
        ("*** Begin Patch\n*** End Patch\n+later\n*** End Patch", 3, "after"),
        ("*** Begin Patch\n*** Environment ID: env-1\n*** End Patch", 2, "unsupported"),
    ];

    for &(input, expected_line, expected_substr) in cases {
        let err = parse_patch(input)
            .expect_err(&format!("expected syntax error for input: {input:?}"));
        assert_eq!(err.code, "PATCH_SYNTAX");
        assert_eq!(err.line_number, expected_line, "input: {input:?}");
        assert!(
            err.reason.contains(expected_substr),
            "expected reason containing {expected_substr:?}, got {:?} for {input:?}",
            err.reason
        );
        assert!(err.message.contains(&format!("line {expected_line}:")));
        // Verify structured AGENTS §6 fields are populated.
        assert!(!err.expected.is_empty());
        assert!(!err.found.is_empty());
        assert!(!err.location.is_empty());
        assert!(!err.fix_hint.is_empty());
        let he = err.to_harness_error();
        assert!(he.found.contains("PATCH_SYNTAX"));
    }

    // Leading lines + heredoc offset counted accurately.
    let wrapped = "\n \n<<'EOF'\n*** Begin Patch\n*** Update File: a\n@@\n*** End Patch\nEOF";
    let err = parse_patch(wrapped).unwrap_err();
    assert_eq!(err.line_number, 7);
}

// =========================================================================
// M2-005: apply_hunks — anchors, sequential cursor, EOF, sentinel retry, failures
// =========================================================================

#[test]
fn apply_hunks_matches_upstream_codex_semantics() {
    // Context anchor + sequential cursor
    assert_eq!(
        apply_hunks("fn a\nx\nfn b\nx\n", &update_hunks(&["@@ fn b", "-x", "+X"])),
        ApplyHunksResult::Ok {
            after: "fn a\nx\nfn b\nX\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks(
            "fn\nx\nfn\nx\n",
            &update_hunks(&["@@ fn", "-x", "+first", "@@ fn", "-x", "+second"])
        ),
        ApplyHunksResult::Ok {
            after: "fn\nfirst\nfn\nsecond\n".to_owned(),
        }
    );

    // 4-pass priority: exact > rstrip > trim > Unicode punctuation
    assert_eq!(
        apply_hunks("x \nx\n", &update_hunks(&["-x", "+X"])),
        ApplyHunksResult::Ok {
            after: "x \nX\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks(" x\nx \n", &update_hunks(&["-x", "+X"])),
        ApplyHunksResult::Ok {
            after: " x\nX\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks("x\u{2013}y\n x-y \n", &update_hunks(&["-x-y", "+X"])),
        ApplyHunksResult::Ok {
            after: "x\u{2013}y\nX\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks(
            "fn \u{201C}a\u{201D}\nx\u{2014}y\n",
            &update_hunks(&["@@ fn \"a\"", "-x-y", "+done"])
        ),
        ApplyHunksResult::Ok {
            after: "fn \u{201C}a\u{201D}\ndone\n".to_owned(),
        }
    );

    // EOF anchor: prefers tail over earlier exact match, and can search before cursor
    assert_eq!(
        apply_hunks("x\nx \n", &update_hunks(&["-x", "+X", "*** End of File"])),
        ApplyHunksResult::Ok {
            after: "x\nX\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks(
            "x\n",
            &update_hunks(&["@@ x", "-x", "+X", "*** End of File"])
        ),
        ApplyHunksResult::Ok {
            after: "X\n".to_owned(),
        }
    );
    // Overlapping EOF hunks retain upstream reverse-splice order.
    assert_eq!(
        apply_hunks(
            "x\n",
            &update_hunks(&["-x", "+first", "@@", "-x", "+second", "*** End of File"])
        ),
        ApplyHunksResult::Ok {
            after: "first\n".to_owned(),
        }
    );

    // Trailing empty-line sentinel retry (context and removed line)
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["-a", "+b", ""])),
        ApplyHunksResult::Ok {
            after: "b\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["-a", "-", "+b"])),
        ApplyHunksResult::Ok {
            after: "b\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["@@ a", "-", "+b"])),
        ApplyHunksResult::Ok {
            after: "a\nb\n".to_owned(),
        }
    );

    // Pure insertion & deletion edge cases
    assert_eq!(
        apply_hunks("", &update_hunks(&["+hello"])),
        ApplyHunksResult::Ok {
            after: "hello\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["-a"])),
        ApplyHunksResult::Ok {
            after: String::new(),
        }
    );
    assert_eq!(
        apply_hunks("a", &update_hunks(&["-a", "+b"])),
        ApplyHunksResult::Ok {
            after: "b\n".to_owned(),
        }
    );
    assert_eq!(
        apply_hunks("x\n", &update_hunks(&["+first", "@@", "+second"])),
        ApplyHunksResult::Ok {
            after: "x\nfirst\nsecond\n".to_owned(),
        }
    );
}

#[test]
fn apply_hunks_returns_structured_context_and_old_lines_failures() {
    // Stage: Context
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["@@ missing", "-a", "+b"])),
        ApplyHunksResult::Err {
            failure: HunkApplyFailure {
                hunk_line_number: 3,
                stage: HunkFailureStage::Context,
                search_start: 0,
                pattern: vec!["missing".to_owned()],
            }
        }
    );

    // Stage: OldLines after anchor advances cursor
    assert_eq!(
        apply_hunks("fn\na\n", &update_hunks(&["@@ fn", "-missing", "+b"])),
        ApplyHunksResult::Err {
            failure: HunkApplyFailure {
                hunk_line_number: 3,
                stage: HunkFailureStage::OldLines,
                search_start: 1,
                pattern: vec!["missing".to_owned()],
            }
        }
    );

    // Failed sentinel retry reports the original pattern (including trailing empty line)
    assert_eq!(
        apply_hunks("a\n", &update_hunks(&["-missing", "-", "+b", "+"])),
        ApplyHunksResult::Err {
            failure: HunkApplyFailure {
                hunk_line_number: 3,
                stage: HunkFailureStage::OldLines,
                search_start: 0,
                pattern: vec!["missing".to_owned(), String::new()],
            }
        }
    );

    // EOF does not fall back to earlier match
    assert_eq!(
        apply_hunks("x\ny\n", &update_hunks(&["-x", "+X", "*** End of File"])),
        ApplyHunksResult::Err {
            failure: HunkApplyFailure {
                hunk_line_number: 3,
                stage: HunkFailureStage::OldLines,
                search_start: 0,
                pattern: vec!["x".to_owned()],
            }
        }
    );

    // BOM is not whitespace so `-a` does not match `\u{FEFF}a`
    assert_eq!(
        apply_hunks("\u{FEFF}a\n", &update_hunks(&["-a", "+b"])),
        ApplyHunksResult::Err {
            failure: HunkApplyFailure {
                hunk_line_number: 3,
                stage: HunkFailureStage::OldLines,
                search_start: 0,
                pattern: vec!["a".to_owned()],
            }
        }
    );
}

// =========================================================================
// M2-005: LocalFileSystem::patch_text & move_file with hunks
// =========================================================================

#[test]
fn local_fs_patch_text_restores_crlf_checks_stale_and_guarantees_zero_change_on_mismatch() {
    let tmp = TempDir::new("local-patch-text");
    let fs_local = local_fs(tmp.path());
    let target = fs_local.resolve("doc.txt", &FsResolveOptions::default()).unwrap();

    // Missing file -> FS_STALE_VERSION
    let missing_err = fs_local
        .patch_text(&target, &update_hunks(&["-old", "+new"]), None, None)
        .unwrap_err();
    assert_eq!(missing_err.code, FsErrorCode::StaleVersion);

    // Write CRLF file and patch it
    let w1 = fs_local
        .write_text(&target, "alpha\r\nbeta\r\ngamma\r\n", None, None)
        .unwrap();
    let hunks = update_hunks(&[" alpha", "-beta", "+BETA", " gamma"]);
    let patched = fs_local
        .patch_text(&target, &hunks, Some(&w1.version), None)
        .unwrap();
    assert_eq!(patched.before, "alpha\nbeta\ngamma\n");
    assert_eq!(patched.after, "alpha\nBETA\ngamma\n");
    assert_ne!(patched.version, w1.version);
    assert_eq!(
        fs::read_to_string(tmp.path().join("doc.txt")).unwrap(),
        "alpha\r\nBETA\r\ngamma\r\n"
    );

    // Stale version fails with FS_STALE_VERSION even with an unmatched hunk
    let stale_err = fs_local
        .patch_text(
            &target,
            &update_hunks(&["-nonexistent", "+x"]),
            Some(&w1.version),
            None,
        )
        .unwrap_err();
    assert_eq!(stale_err.code, FsErrorCode::StaleVersion);

    // Unmatched hunk fails with FS_PATCH_MISMATCH and leaves disk completely untouched
    let mismatch_err = fs_local
        .patch_text(
            &target,
            &update_hunks(&["-nonexistent", "+x"]),
            Some(&patched.version),
            None,
        )
        .unwrap_err();
    assert_eq!(mismatch_err.code, FsErrorCode::PatchMismatch);
    assert!(mismatch_err.message.contains("hunk at patch line 3 (oldLines)"));
    assert_eq!(
        fs::read_to_string(tmp.path().join("doc.txt")).unwrap(),
        "alpha\r\nBETA\r\ngamma\r\n"
    );
    assert_eq!(
        fs_local.stat(&target, None).unwrap().unwrap().version,
        patched.version
    );
}

#[test]
fn local_fs_move_file_applies_hunks_preserves_crlf_and_rejects_mismatch_cleanly() {
    let tmp = TempDir::new("local-move-hunks");
    let fs_local = local_fs(tmp.path());
    let src = fs_local.resolve("src.txt", &FsResolveOptions::default()).unwrap();
    let dst = fs_local.resolve("dst.txt", &FsResolveOptions::default()).unwrap();

    let w_src = fs_local
        .write_text(&src, "old\r\ntail\r\n", None, None)
        .unwrap();

    // Unmatched move hunks reject with FS_PATCH_MISMATCH; source stays, destination not created.
    let bad_move = fs_local
        .move_file(
            &src,
            &dst,
            &FsMoveOptions {
                hunks: Some(update_hunks(&["-missing", "+x"])),
                expected_source: Some(w_src.version.clone()),
                expected_destination: Some(FsWriteIntent::CreateIfAbsent),
            },
            None,
        )
        .unwrap_err();
    assert_eq!(bad_move.code, FsErrorCode::PatchMismatch);
    assert!(tmp.path().join("src.txt").exists());
    assert!(!tmp.path().join("dst.txt").exists());

    // Valid move with hunks patches destination, preserves CRLF, keeps unpatched source_before, removes source.
    let moved = fs_local
        .move_file(
            &src,
            &dst,
            &FsMoveOptions {
                hunks: Some(update_hunks(&["-old", "+new", " tail"])),
                expected_source: Some(w_src.version),
                expected_destination: Some(FsWriteIntent::CreateIfAbsent),
            },
            None,
        )
        .unwrap();
    assert!(moved.source_deleted());
    assert_eq!(moved.source_before.as_deref(), Some("old\ntail\n"));
    assert_eq!(moved.destination.operation, FsWriteOperation::Create);
    assert_eq!(moved.destination.before, None);
    assert_eq!(moved.destination.after, "new\ntail\n");
    assert!(!tmp.path().join("src.txt").exists());
    assert_eq!(
        fs::read_to_string(tmp.path().join("dst.txt")).unwrap(),
        "new\r\ntail\r\n"
    );
}

// =========================================================================
// M2-006: apply_patch executor — multi-file success, preflight refusals,
//         chained simulation, mid-commit stop without rollback, rendering, tool
// =========================================================================

#[test]
fn apply_patch_multi_file_all_four_ops_updates_observations_and_renders_summary() {
    let tmp = TempDir::new("apply-multi");
    let (ctx, policy, owner) = setup_ctx(tmp.path());

    seed_observed(&ctx, "edit.txt", "old\r\n");
    seed_observed(&ctx, "del.txt", "gone\n");
    seed_observed(&ctx, "src.txt", "before\r\n");

    let patch_text = wrap_patch(&[
        "*** Update File: edit.txt",
        "@@",
        "-old",
        "+new",
        "*** Add File: created.txt",
        "+fresh",
        "*** Delete File: del.txt",
        "*** Update File: src.txt",
        "*** Move to: dst.txt",
        "@@",
        "-before",
        "+after",
    ]);

    let report = execute_patch(&ctx, &PatchExecutionRequest::new(&patch_text));
    let value = patch_tool_value(report).expect("multi-file patch should commit");
    assert_eq!(value.phase, "commit");
    assert!(!value.cancelled);
    assert!(!patch_stopped(&value));
    assert_eq!(value.operations.len(), 4);
    assert_eq!(value.operations[0].kind, PatchOperationKind::Update);
    assert_eq!(value.operations[1].kind, PatchOperationKind::Add);
    assert_eq!(value.operations[2].kind, PatchOperationKind::Delete);
    assert_eq!(value.operations[3].kind, PatchOperationKind::Move);
    assert!(value
        .operations
        .iter()
        .all(|o| o.status == PatchToolOperationStatus::Completed));

    // Disk state & CRLF preservation
    assert_eq!(fs::read_to_string(tmp.path().join("edit.txt")).unwrap(), "new\r\n");
    assert_eq!(fs::read_to_string(tmp.path().join("created.txt")).unwrap(), "fresh\n");
    assert!(!tmp.path().join("del.txt").exists());
    assert!(!tmp.path().join("src.txt").exists());
    assert_eq!(fs::read_to_string(tmp.path().join("dst.txt")).unwrap(), "after\r\n");

    // Observations updated: Present for edit/created/dst, Absent for del/src
    let target = |rel: &str| ctx.fs.resolve(rel, &ctx.resolve_options()).unwrap();
    assert!(matches!(
        policy.get(&owner, &target("edit.txt")),
        Some(FsObservation::Present { .. })
    ));
    assert!(matches!(
        policy.get(&owner, &target("created.txt")),
        Some(FsObservation::Present { .. })
    ));
    assert!(matches!(
        policy.get(&owner, &target("dst.txt")),
        Some(FsObservation::Present { .. })
    ));
    assert_eq!(policy.get(&owner, &target("del.txt")), Some(FsObservation::Absent));
    assert_eq!(policy.get(&owner, &target("src.txt")), Some(FsObservation::Absent));

    // Rendering groups A / M (including moved dst) / D
    let rendered = render_patch(&value);
    let p_created = ctx.fs.process_path(&target("created.txt"));
    let p_edit = ctx.fs.process_path(&target("edit.txt"));
    let p_dst = ctx.fs.process_path(&target("dst.txt"));
    let p_del = ctx.fs.process_path(&target("del.txt"));
    assert_eq!(
        rendered,
        format!(
            "Success. Updated the following files:\nA {p_created}\nM {p_edit}\nM {p_dst}\nD {p_del}"
        )
    );

    // Presentation metadata: creations store no diff; edits and removals store diffs
    let meta = patch_presentation_meta(&value);
    assert!(!meta.stopped);
    assert_eq!(meta.diffs.len(), 3);
    assert_eq!(meta.diffs[0].old_text.as_deref(), Some("old"));
    assert_eq!(meta.diffs[0].new_text, "new");
    assert_eq!(meta.diffs[1].old_text.as_deref(), Some("gone\n"));
    assert_eq!(meta.diffs[1].new_text, "");
    assert_eq!(meta.diffs[2].old_text.as_deref(), Some("before\n"));
    assert_eq!(meta.diffs[2].new_text, "");

    // Result preview card
    let res_view = present_patch_result(false, Some(&meta)).unwrap();
    assert_eq!(res_view.title, "Apply patch");
    assert_eq!(present_patch_result(true, Some(&meta)), None);

    // Empty patch confirmation
    let empty_report = execute_patch(&ctx, &PatchExecutionRequest::new(wrap_patch(&[])));
    let empty_val = patch_tool_value(empty_report).unwrap();
    assert_eq!(render_patch(&empty_val), "Success. No operations in patch.");
}

#[test]
fn apply_patch_chained_operations_and_aliased_targets_simulate_and_commit() {
    let tmp = TempDir::new("apply-chained");
    let (ctx, policy, owner) = setup_ctx(tmp.path());

    // Create -> update -> move -> update -> delete all in one patch
    let patch_text = wrap_patch(&[
        "*** Add File: a.txt",
        "+one",
        "*** Update File: ./a.txt",
        "@@",
        "-one",
        "+two",
        "*** Update File: a.txt",
        "*** Move to: b.txt",
        "@@",
        "-two",
        "+three",
        "*** Update File: b.txt",
        "@@",
        "-three",
        "+four",
        "*** Delete File: b.txt",
        "*** Add File: b.txt",
        "+final",
    ]);

    let report = execute_patch(&ctx, &PatchExecutionRequest::new(&patch_text));
    let value = patch_tool_value(report).expect("chained patch should succeed");
    assert!(!patch_stopped(&value));
    assert!(!tmp.path().join("a.txt").exists());
    assert_eq!(fs::read_to_string(tmp.path().join("b.txt")).unwrap(), "final\n");

    let target_b = ctx.fs.resolve("b.txt", &ctx.resolve_options()).unwrap();
    assert!(matches!(
        policy.get(&owner, &target_b),
        Some(FsObservation::Present { .. })
    ));
}

#[test]
fn apply_patch_preflight_refusals_change_nothing_and_preserve_observations() {
    let tmp = TempDir::new("apply-preflight");
    let (ctx, policy, owner) = setup_ctx(tmp.path());

    // 1. Add existing unobserved file -> FS_NOT_OBSERVED; sibling valid add is NOT written.
    fs::write(tmp.path().join("exists.txt"), "keep\n").unwrap();
    let add_existing = wrap_patch(&[
        "*** Add File: brand_new.txt",
        "+should not be created",
        "*** Add File: exists.txt",
        "+clobber",
    ]);
    let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(add_existing)))
        .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::NotObserved));
    assert_eq!(err.error_name(), "FsError");
    assert!(err.message.contains("Patch rejected before any change (1 problems):"));
    assert!(err.message.contains("read the file, then retry"));
    assert!(!tmp.path().join("brand_new.txt").exists());
    assert_eq!(fs::read_to_string(tmp.path().join("exists.txt")).unwrap(), "keep\n");

    // 2. Delete unobserved file -> FS_NOT_OBSERVED; file remains intact.
    let del_unobserved = wrap_patch(&["*** Delete File: exists.txt"]);
    let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(del_unobserved)))
        .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::NotObserved));
    assert!(tmp.path().join("exists.txt").exists());

    // 3. Hunk mismatch reports hunkLine + 80-char UTF-8 safe preview; sibling add not written.
    seed_observed(&ctx, "tracked.txt", "hello\n");
    let long_emoji = format!("-{}", "🙂".repeat(81));
    let mismatch = wrap_patch(&[
        "*** Add File: untouched.txt",
        "+no",
        "*** Update File: tracked.txt",
        "@@",
        &long_emoji,
        "+new",
    ]);
    let report = execute_patch(&ctx, &PatchExecutionRequest::new(mismatch));
    match &report {
        PatchExecutionReport::Preflight { refusals } => {
            assert_eq!(refusals.len(), 1);
            assert_eq!(refusals[0].failure.code, PatchFailureCode::Fs(FsErrorCode::PatchMismatch));
            assert_eq!(refusals[0].failure.hunk_line, Some(5));
            assert!(refusals[0]
                .failure
                .message
                .contains(&format!("{}…", "🙂".repeat(80))));
        }
        other => panic!("expected preflight refusal, got {other:?}"),
    }
    let err = patch_tool_value(report).unwrap_err();
    assert_eq!(err.hunk_line, Some(5));
    assert!(!tmp.path().join("untouched.txt").exists());

    // 4. Same-target move -> FS_SAME_TARGET
    let same_move = wrap_patch(&[
        "*** Update File: tracked.txt",
        "*** Move to: ./tracked.txt",
        "@@",
        "-hello",
        "+hi",
    ]);
    let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(same_move)))
        .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::SameTarget));

    // 5. NUL byte past 8192-byte read sample -> FS_NOT_TEXT during preflight, zero writes.
    let binary_late = format!("{}\0tail\n", "text\n".repeat(2048));
    seed_observed(&ctx, "late_nul.txt", &binary_late);
    let patch_late_nul = wrap_patch(&[
        "*** Add File: never.txt",
        "+nope",
        "*** Update File: late_nul.txt",
        "@@",
        "-text",
        "+new",
    ]);
    let err = patch_tool_value(execute_patch(
        &ctx,
        &PatchExecutionRequest::new(patch_late_nul),
    ))
    .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::NotText));
    assert!(!tmp.path().join("never.txt").exists());

    // 6. Syntax error fails before touching disk or observations.
    let syn_err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new("bad")))
        .unwrap_err();
    assert_eq!(syn_err.code, PatchFailureCode::PatchSyntax);
    assert_eq!(syn_err.error_name(), "PatchToolError");

    // Verify observation of `exists.txt` was never created by preflight reads.
    let exists_target = ctx.fs.resolve("exists.txt", &ctx.resolve_options()).unwrap();
    assert_eq!(policy.get(&owner, &exists_target), None);
}

#[cfg(unix)]
#[test]
fn apply_patch_rejects_symlink_delete_and_move_sources_while_allowing_symlink_update() {
    let tmp = TempDir::new("apply-symlink");
    let (ctx, _, _) = setup_ctx(tmp.path());

    seed_observed(&ctx, "real.txt", "old\n");
    symlink(tmp.path().join("real.txt"), tmp.path().join("link.txt")).unwrap();

    // Delete symlink rejected with PATCH_SYMLINK_SOURCE
    let del_link = wrap_patch(&["*** Delete File: link.txt"]);
    let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(del_link)))
        .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::PatchSymlinkSource);
    assert_eq!(err.error_name(), "PatchToolError");
    assert!(tmp.path().join("real.txt").exists());

    // Move symlink rejected with PATCH_SYMLINK_SOURCE
    let move_link = wrap_patch(&[
        "*** Update File: link.txt",
        "*** Move to: dest.txt",
        "@@",
        "-old",
        "+new",
    ]);
    let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(move_link)))
        .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::PatchSymlinkSource);

    // Update through symlink succeeds and updates target
    let upd_link = wrap_patch(&["*** Update File: link.txt", "@@", "-old", "+updated"]);
    let val = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(upd_link)))
        .expect("update through symlink should succeed");
    assert!(!patch_stopped(&val));
    assert_eq!(fs::read_to_string(tmp.path().join("real.txt")).unwrap(), "updated\n");
}

/// Fault-injecting wrapper over [`LocalFileSystem`] used to deterministically test
/// mid-commit failures, partial move retention, and uncertain I/O replies.
struct FaultyFs {
    inner: LocalFileSystem,
    mode: Mutex<FaultMode>,
}

enum FaultMode {
    None,
    FailSecondWritePermission { writes: usize },
    RetainMoveSource,
    LostReplyAfterPatch,
    FailFirstWriteSandbox,
}

impl FaultyFs {
    fn new(inner: LocalFileSystem, mode: FaultMode) -> Self {
        Self {
            inner,
            mode: Mutex::new(mode),
        }
    }
}

impl FileSystem for FaultyFs {
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError> {
        self.inner.resolve(path, opts)
    }
    fn process_path(&self, target: &FsTarget) -> String {
        self.inner.process_path(target)
    }
    fn file_url(&self, target: &FsTarget) -> String {
        self.inner.file_url(target)
    }
    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool {
        self.inner.contains(parent, child)
    }
    fn stat(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<Option<FsInfo>, FsError> {
        self.inner.stat(target, abort)
    }
    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError> {
        self.inner.lstat(path, opts)
    }
    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError> {
        self.inner.read_text(target, abort)
    }
    fn stream_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<TextChunkStream, FsError> {
        self.inner.stream_text(target, abort)
    }
    fn read_bytes(&self, target: &FsTarget, max_bytes: usize, abort: Option<&AtomicBool>) -> Result<Vec<u8>, FsError> {
        self.inner.read_bytes(target, max_bytes, abort)
    }
    fn read_byte_range(&self, target: &FsTarget, range: FsByteRange, abort: Option<&AtomicBool>) -> Result<Vec<u8>, FsError> {
        self.inner.read_byte_range(target, range, abort)
    }
    fn list_dir(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<Vec<FsDirEntry>, FsError> {
        self.inner.list_dir(target, abort)
    }
    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError> {
        let mut mode = self.mode.lock().unwrap();
        match &mut *mode {
            FaultMode::FailSecondWritePermission { writes } => {
                *writes += 1;
                if *writes == 2 {
                    return Err(FsError::new(
                        FsErrorCode::PermissionDenied,
                        format!("cannot write \"{}\": permission denied", target.display_path),
                        "writable destination",
                        "injected EACCES",
                        "test::FaultyFs::write_text",
                        "fix permissions",
                    ));
                }
            }
            FaultMode::FailFirstWriteSandbox => {
                return Err(FsError::new(
                    FsErrorCode::SandboxDenied,
                    format!("cannot write \"{}\": denied by read-only sandbox", target.display_path),
                    "writable sandbox",
                    "read-only",
                    "test::FaultyFs::write_text",
                    "escalate sandbox",
                ));
            }
            _ => {}
        }
        drop(mode);
        self.inner.write_text(target, content, expected, abort)
    }
    fn write_bytes(
        &self,
        target: &FsTarget,
        data: &[u8],
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteBytesOutcome, FsError> {
        self.inner.write_bytes(target, data, expected, abort)
    }
    fn edit_text(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.inner.edit_text(target, edit, expected, abort)
    }
    fn patch_text(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        let lost = matches!(*self.mode.lock().unwrap(), FaultMode::LostReplyAfterPatch);
        let res = self.inner.patch_text(target, hunks, expected, abort)?;
        if lost {
            return Err(FsError::new(
                FsErrorCode::IoError,
                "reply lost",
                "commit reply",
                "injected connection loss after disk commit",
                "test::FaultyFs::patch_text",
                "re-read target",
            ));
        }
        Ok(res)
    }
    fn delete_file(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsDeleteOutcome, FsError> {
        self.inner.delete_file(target, expected, abort)
    }
    fn move_file(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
    ) -> Result<FsMoveOutcome, FsError> {
        let retain = matches!(*self.mode.lock().unwrap(), FaultMode::RetainMoveSource);
        if !retain {
            return self.inner.move_file(source, destination, options, abort);
        }
        let source_before = self.inner.read_text(source, abort)?;
        let patched = match options.hunks.as_deref() {
            Some(hunks) => apply_hunks(&source_before.replace("\r\n", "\n"), hunks)
                .into_result()
                .expect("apply hunks"),
            None => source_before.clone(),
        };
        let dst_outcome =
            self.inner
                .write_text(destination, &patched, options.expected_destination.as_ref(), abort)?;
        Ok(FsMoveOutcome {
            source_before: Some(source_before),
            destination: dst_outcome,
            source_removal: FsMoveSourceRemoval::Retained(FsMoveSourceFailure {
                code: FsErrorCode::PermissionDenied,
                message: "source removal denied".to_owned(),
            }),
        })
    }
}

#[test]
fn apply_patch_mid_commit_failure_stops_without_rollback_and_reports_partial_and_unknown() {
    // 1. Op 2 fails permission denied: Op 1 stays on disk & observed; Op 3 skipped.
    {
        let tmp = TempDir::new("mid-fail");
        let fs_arc = Arc::new(FaultyFs::new(
            local_fs(tmp.path()),
            FaultMode::FailSecondWritePermission { writes: 0 },
        ));
        let policy = Arc::new(ObservedStateGate::new());
        let owner = FsObservationOwner::new("s1").unwrap();
        let ctx = FsToolContext::new(fs_arc)
            .with_policy(Arc::clone(&policy))
            .with_owner(owner.clone());

        let p = wrap_patch(&[
            "*** Add File: first.txt",
            "+one",
            "*** Add File: second.txt",
            "+two",
            "*** Add File: third.txt",
            "+three",
        ]);
        let val = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(p)))
            .expect("partial commit should return value");
        assert!(patch_stopped(&val));
        assert_eq!(val.operations[0].status, PatchToolOperationStatus::Completed);
        assert_eq!(val.operations[1].status, PatchToolOperationStatus::Failed);
        assert_eq!(val.operations[2].status, PatchToolOperationStatus::Skipped);
        assert_eq!(fs::read_to_string(tmp.path().join("first.txt")).unwrap(), "one\n");
        assert!(!tmp.path().join("second.txt").exists());
        assert!(!tmp.path().join("third.txt").exists());

        let rendered = render_patch(&val);
        assert!(rendered.contains("Patch stopped after 1 of 3 operations."));
        assert!(rendered.contains("Completed:\nA "));
        assert!(rendered.contains("Failed:\n- operation 2 (add "));
        assert!(rendered.contains("Not executed:\n- operation 3 (add "));
    }

    // 2. Partial move: destination written & observed, source retained, next op skipped.
    {
        let tmp = TempDir::new("partial-move");
        let fs_arc = Arc::new(FaultyFs::new(
            local_fs(tmp.path()),
            FaultMode::RetainMoveSource,
        ));
        let policy = Arc::new(ObservedStateGate::new());
        let owner = FsObservationOwner::new("s2").unwrap();
        let ctx = FsToolContext::new(fs_arc)
            .with_policy(Arc::clone(&policy))
            .with_owner(owner.clone());

        seed_observed(&ctx, "a.txt", "old\n");
        let p = wrap_patch(&[
            "*** Add File: first.txt",
            "+ok",
            "*** Update File: a.txt",
            "*** Move to: b.txt",
            "@@",
            "-old",
            "+new",
            "*** Add File: last.txt",
            "+skipped",
        ]);
        let val = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(p))).unwrap();
        assert!(patch_stopped(&val));
        assert_eq!(fs::read_to_string(tmp.path().join("first.txt")).unwrap(), "ok\n");
        assert_eq!(fs::read_to_string(tmp.path().join("a.txt")).unwrap(), "old\n");
        assert_eq!(fs::read_to_string(tmp.path().join("b.txt")).unwrap(), "new\n");
        assert!(!tmp.path().join("last.txt").exists());

        let rendered = render_patch(&val);
        assert!(rendered.contains("was written; source "));
        assert!(rendered.contains("remains"));
        assert!(rendered.contains("Not executed:\n- operation 3"));
    }

    // 3. Lost reply after disk change -> Outcome::Unknown with re-read remedy.
    {
        let tmp = TempDir::new("lost-reply");
        let fs_arc = Arc::new(FaultyFs::new(
            local_fs(tmp.path()),
            FaultMode::LostReplyAfterPatch,
        ));
        let policy = Arc::new(ObservedStateGate::new());
        let owner = FsObservationOwner::new("s3").unwrap();
        let ctx = FsToolContext::new(fs_arc)
            .with_policy(Arc::clone(&policy))
            .with_owner(owner.clone());

        seed_observed(&ctx, "a.txt", "old\n");
        let p = wrap_patch(&[
            "*** Update File: a.txt",
            "@@",
            "-old",
            "+new",
            "*** Add File: b.txt",
            "+skipped",
        ]);
        let report = execute_patch(&ctx, &PatchExecutionRequest::new(p));
        match &report {
            PatchExecutionReport::Commit { outcomes, .. } => {
                assert!(matches!(outcomes[0], PatchOperationOutcome::Unknown { .. }));
                assert!(matches!(outcomes[1], PatchOperationOutcome::Skipped { .. }));
            }
            other => panic!("expected commit report, got {other:?}"),
        }
        let val = patch_tool_value(report).unwrap();
        let rendered = render_patch(&val);
        assert!(rendered.contains("Outcome unknown:"));
        assert!(rendered.contains("re-read the affected files before retrying"));
        assert_eq!(fs::read_to_string(tmp.path().join("a.txt")).unwrap(), "new\n");
        assert!(!tmp.path().join("b.txt").exists());
    }

    // 4. First-operation failure with zero disk changes rejects like a preflight refusal.
    {
        let tmp = TempDir::new("first-fail");
        let fs_arc = Arc::new(FaultyFs::new(
            local_fs(tmp.path()),
            FaultMode::FailFirstWriteSandbox,
        ));
        let ctx = FsToolContext::new(fs_arc);
        let p = wrap_patch(&["*** Add File: a.txt", "+x", "*** Add File: b.txt", "+y"]);
        let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(p)))
            .unwrap_err();
        assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::SandboxDenied));
        assert!(err.message.contains("Patch rejected before any change (1 problems):"));
    }

    // Keep FaultMode::None variant exercised to avoid dead-code warnings.
    let tmp = TempDir::new("fault-none");
    let noop = FaultyFs::new(local_fs(tmp.path()), FaultMode::None);
    let _ = noop.resolve("x", &FsResolveOptions::default()).unwrap();
}

#[test]
fn apply_patch_respects_session_cwd_and_confined_root() {
    let tmp = TempDir::new("session-cwd-patch");
    let dir_a = tmp.path().join("a");
    let dir_b = tmp.path().join("b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    // Relative paths inside patch resolve against session_cwd (`dir_b`), not provider cwd (`dir_a`).
    let ctx = FsToolContext::new(Arc::new(local_fs(&dir_a))).with_session_cwd(&dir_b);
    let p = wrap_patch(&["*** Add File: rel.txt", "+in-b"]);
    let val = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(p))).unwrap();
    assert!(!patch_stopped(&val));
    assert!(dir_b.join("rel.txt").exists());
    assert!(!dir_a.join("rel.txt").exists());

    // Confined root rejects `..` escape during plan/preflight with FS_SANDBOX_DENIED.
    let confined_fs =
        LocalFileSystem::new(LocalFileSystemConfig::confined(&dir_b)).unwrap();
    let confined_ctx = FsToolContext::new(Arc::new(confined_fs));
    let escape = wrap_patch(&["*** Add File: ../escaped.txt", "+nope"]);
    let err = patch_tool_value(execute_patch(
        &confined_ctx,
        &PatchExecutionRequest::new(escape),
    ))
    .unwrap_err();
    assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::SandboxDenied));
    assert!(!tmp.path().join("escaped.txt").exists());
}

#[test]
fn apply_patch_presentation_preview_and_tool_dispatch_with_caps() {
    // Call preview without filesystem access
    let preview_patch = wrap_patch(&[
        "*** Add File: a",
        "+new",
        "*** Update File: b",
        "@@",
        "-old",
        "+new",
        "*** Delete File: c",
        "*** Update File: d",
        "*** Move to: e",
        "@@",
        "-x",
        "+y",
    ]);
    let preview = present_patch_call(&preview_patch).unwrap();
    assert_eq!(preview.card, "diff");
    assert_eq!(preview.title, "Apply patch (5 files)");
    assert_eq!(
        preview.locations,
        vec![
            PatchLocation { path: "a".to_owned() },
            PatchLocation { path: "b".to_owned() },
            PatchLocation { path: "c".to_owned() },
            PatchLocation { path: "d".to_owned() },
            PatchLocation { path: "e".to_owned() },
        ]
    );
    assert_eq!(
        preview.diffs,
        vec![
            FileDiff {
                path: "a".to_owned(),
                old_text: None,
                new_text: "new\n".to_owned(),
            },
            FileDiff {
                path: "b".to_owned(),
                old_text: Some("old".to_owned()),
                new_text: "new".to_owned(),
            },
            FileDiff {
                path: "d".to_owned(),
                old_text: Some("x".to_owned()),
                new_text: "y".to_owned(),
            },
        ]
    );
    assert_eq!(present_patch_call("invalid"), None);
    assert_eq!(
        present_patch_call(&wrap_patch(&["*** Delete File: only"]))
            .unwrap()
            .title,
        "Apply patch (1 file)"
    );

    // Guidance & description constants match upstream verbatim
    assert!(APPLY_PATCH_GUIDANCE.contains("Prefer apply_patch over separate edit calls"));
    assert!(APPLY_PATCH_GUIDANCE.contains("not rolled back"));
    assert!(APPLY_PATCH_DESCRIPTION.contains("Create, update, delete, or move UTF-8 text files"));

    // Tool registration, Cap::Fs gate, argument validation, and end-to-end dispatch
    let tmp = TempDir::new("apply-tool-dispatch");
    let (ctx, _, _) = setup_ctx(tmp.path());
    let tool = apply_patch_tool(ctx.clone());
    assert_eq!(tool.name(), "apply_patch");
    assert_eq!(tool.declared_caps(), &[Cap::Fs]);

    let sink = Arc::new(MemoryToolSink::new());
    let svc = ToolsService::new(sink);
    let disp = svc.register(tool).unwrap();

    // Denied when Cap::Fs is not granted (Invariant #2)
    let denied_gate = CapabilityGate::deny_all("patch-test");
    let req_ok = ToolExecutionRequest::new(
        ToolCallId::new("call-p1").unwrap(),
        "apply_patch",
        ToolInput::map([("input", wrap_patch(&["*** Add File: hello.txt", "+world"]))]),
    );
    let cap_err = svc.dispatch(&req_ok, &denied_gate).unwrap_err();
    assert_eq!(cap_err.code, harness_types::ErrorCode::CapabilityDenied);
    assert!(!tmp.path().join("hello.txt").exists());

    // Granted Cap::Fs succeeds
    let gate = CapabilityGate::from_grants(
        "patch-test",
        [Grant::new(vec!["test".to_owned()], [Cap::Fs])],
    );
    let res = svc.dispatch(&req_ok, &gate).unwrap();
    assert!(res.is_success());
    assert!(res.content()[0].contains("Success. Updated the following files:"));
    assert!(res.as_success().unwrap().value.contains("\"phase\":\"commit\""));
    assert_eq!(fs::read_to_string(tmp.path().join("hello.txt")).unwrap(), "world\n");

    // Missing `input` parameter fails with INVALID_INPUT
    let req_missing = ToolExecutionRequest::new(
        ToolCallId::new("call-p2").unwrap(),
        "apply_patch",
        ToolInput::Text("{}".to_owned()),
    );
    let missing_res = svc.dispatch(&req_missing, &gate).unwrap();
    let missing_fail = missing_res.as_failure().expect("expected args failure");
    assert_eq!(missing_fail.error.info.as_ref().unwrap().code, "INVALID_INPUT");

    // Syntax error returns structured ToolFailure with PATCH_SYNTAX / PatchToolError
    let req_syn = ToolExecutionRequest::new(
        ToolCallId::new("call-p3").unwrap(),
        "apply_patch",
        ToolInput::Text(r#"{"input":"not a patch"}"#.to_owned()),
    );
    let syn_res = svc.dispatch(&req_syn, &gate).unwrap();
    let syn_fail = syn_res.as_failure().expect("expected syntax failure");
    let syn_info = syn_fail.error.info.as_ref().unwrap();
    assert_eq!(syn_info.name, "PatchToolError");
    assert_eq!(syn_info.code, "PATCH_SYNTAX");

    // Verify real-FS permission failure on Unix retains completed op without rollback
    #[cfg(unix)]
    {
        let locked = tmp.path().join("locked_dir");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o555)).unwrap();
        let perm_patch = wrap_patch(&[
            "*** Add File: kept.txt",
            "+kept",
            "*** Add File: locked_dir/blocked.txt",
            "+denied",
            "*** Add File: skipped.txt",
            "+skipped",
        ]);
        let req_perm = ToolExecutionRequest::new(
            ToolCallId::new("call-p4").unwrap(),
            "apply_patch",
            ToolInput::map([("input", perm_patch)]),
        );
        let perm_res = svc.dispatch(&req_perm, &gate).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        // When running as non-root, op 2 fails with EACCES and stops without rolling back op 1.
        if !locked.join("blocked.txt").exists() {
            assert!(perm_res.is_success());
            assert!(perm_res.content()[0].contains("Patch stopped after 1 of 3 operations."));
            assert!(tmp.path().join("kept.txt").exists());
            assert!(!tmp.path().join("skipped.txt").exists());
        }
    }

    let _ = disp.dispose();
}

#[test]
fn apply_patch_handles_stale_preflight_bare_policy_and_pre_abort() {
    // 1. Stale version during preflight rejects before any write and preserves observation.
    {
        let tmp = TempDir::new("stale-preflight");
        let (ctx, _, _) = setup_ctx(tmp.path());
        seed_observed(&ctx, "a.txt", "old\n");
        // External modification makes observed version stale.
        fs::write(tmp.path().join("a.txt"), "external\n").unwrap();

        let p = wrap_patch(&[
            "*** Add File: b.txt",
            "+never",
            "*** Update File: a.txt",
            "@@",
            "-external",
            "+mine",
        ]);
        let err = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(p)))
            .unwrap_err();
        assert_eq!(err.code, PatchFailureCode::Fs(FsErrorCode::StaleVersion));
        assert!(err.message.contains("re-read the file, then retry"));
        assert!(!tmp.path().join("b.txt").exists());
        assert_eq!(fs::read_to_string(tmp.path().join("a.txt")).unwrap(), "external\n");
    }

    // 2. Bare provider (`policy: None`) allows unread updates/moves/deletes on hunk match,
    //    while still rejecting directory targets (`FS_NOT_REGULAR_FILE`) and hunk mismatches.
    {
        let tmp = TempDir::new("bare-policy");
        fs::write(tmp.path().join("u.txt"), "old\n").unwrap();
        fs::create_dir(tmp.path().join("subdir")).unwrap();
        let ctx = FsToolContext::new(Arc::new(local_fs(tmp.path())));

        let dir_err = patch_tool_value(execute_patch(
            &ctx,
            &PatchExecutionRequest::new(wrap_patch(&["*** Delete File: subdir"])),
        ))
        .unwrap_err();
        assert_eq!(dir_err.code, PatchFailureCode::Fs(FsErrorCode::NotRegularFile));

        let ok_patch = wrap_patch(&[
            "*** Update File: u.txt",
            "*** Move to: v.txt",
            "@@",
            "-old",
            "+new",
        ]);
        let val = patch_tool_value(execute_patch(&ctx, &PatchExecutionRequest::new(ok_patch)))
            .expect("bare policy move should succeed");
        assert!(!patch_stopped(&val));
        assert!(!tmp.path().join("u.txt").exists());
        assert_eq!(fs::read_to_string(tmp.path().join("v.txt")).unwrap(), "new\n");
    }

    // 3. Pre-aborted request refuses during resolution with FS_ABORTED and zero disk changes.
    {
        let tmp = TempDir::new("pre-abort");
        let (ctx, _, _) = setup_ctx(tmp.path());
        let abort = Arc::new(AtomicBool::new(true));
        let p = wrap_patch(&["*** Add File: a.txt", "+x", "*** Delete File: b.txt"]);
        let report = execute_patch(&ctx, &PatchExecutionRequest::new(p).with_abort(abort));
        match report {
            PatchExecutionReport::Preflight { refusals } => {
                assert_eq!(refusals.len(), 2);
                assert_eq!(refusals[0].failure.code, PatchFailureCode::Fs(FsErrorCode::Aborted));
                assert_eq!(refusals[1].failure.code, PatchFailureCode::Fs(FsErrorCode::Aborted));
            }
            other => panic!("expected preflight FS_ABORTED refusals, got {other:?}"),
        }
        assert!(!tmp.path().join("a.txt").exists());
    }
}

