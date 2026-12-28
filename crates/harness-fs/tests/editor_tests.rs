//! Unit and integration tests for `harness-fs::editor` (M2-009 & M2-010:
//! `tool-str-replace-editor` pure logic, 4-command execution, observation policy,
//! call presentation, strict JSON schema validation, and `Cap::Fs` dispatch gating).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{
    MemoryToolSink, ToolExecutionRequest, ToolInput, ToolLogSink, ToolRegistry, ToolsService,
};
use harness_fs::{
    create_file, dir_entry_type_marker, execute_editor, format_directory_listing,
    format_file_view, fs_tools, insert_in_file, is_visible_dir_entry, line_numbers_at,
    match_offsets, maybe_truncate, parse_editor_args_json, present_editor_call, replace_in_file,
    required_for_command, str_replace_editor_tool, view_path, DirectoryListingRow, EditorArgs,
    EditorCallDiff, EditorCallView, EditorCommand, EditorConfig, EditorError, EditorLocation,
    FileSystem, FsByteRange, FsDeleteOutcome, FsDirEntry, FsEditOutcome, FsEditRequest,
    FsEntryType, FsError, FsErrorCode, FsInfo, FsMoveOptions, FsMoveOutcome, FsObservation,
    FsObservationOwner, FsPathInfo, FsResolveOptions, FsTarget, FsToolContext, FsVersion,
    FsWriteBytesOutcome, FsWriteIntent, FsWriteOutcome, LocalFileSystem, LocalFileSystemConfig,
    NullableArg, ObservedStateGate, PatchHunk, TextChunkStream, DEFAULT_DESCRIPTION,
    DEFAULT_MAX_OUTPUT_CHARS, EDITOR_PARAMETERS_SCHEMA, MAX_SAFE_INTEGER, TRUNCATED_MESSAGE,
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
            "harness-fs-editor-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn join_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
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

fn setup_local(
    root: &Path,
    with_policy: bool,
    owner: Option<&str>,
) -> (FsToolContext, Option<Arc<ObservedStateGate>>) {
    let fs: Arc<dyn FileSystem> =
        Arc::new(LocalFileSystem::new(LocalFileSystemConfig::new(root)).unwrap());
    let mut ctx = FsToolContext::new(fs);
    let gate = if with_policy {
        let g = Arc::new(ObservedStateGate::new());
        ctx = ctx.with_policy(Arc::clone(&g));
        Some(g)
    } else {
        None
    };
    if let Some(owner_id) = owner {
        ctx = ctx.with_owner(FsObservationOwner::new(owner_id).unwrap());
    }
    (ctx, gate)
}

fn setup_service(
    ctx: FsToolContext,
    config: EditorConfig,
) -> (
    ToolsService,
    Arc<MemoryToolSink>,
    Box<dyn std::any::Any>,
    CapabilityGate,
) {
    let sink = Arc::new(MemoryToolSink::new());
    let sink_dyn: Arc<dyn ToolLogSink> = sink.clone();
    let svc = ToolsService::new(sink_dyn);
    let tool = str_replace_editor_tool(ctx, config).expect("valid config");
    let disp = svc.register(tool).expect("register str_replace_editor");
    let allow_gate = CapabilityGate::from_grants(
        "editor-test",
        [Grant::new(vec!["test".to_owned()], [Cap::Fs])],
    );
    (svc, sink, Box::new(disp), allow_gate)
}

fn dispatch_json(
    svc: &ToolsService,
    gate: &CapabilityGate,
    id: &str,
    json: &str,
) -> harness_core::ToolExecutionResult {
    let req = ToolExecutionRequest::new(
        ToolCallId::new(id).unwrap(),
        "str_replace_editor",
        ToolInput::Text(json.to_owned()),
    );
    svc.dispatch(&req, gate).expect("dispatch should return result")
}

/// Delegating wrapper around `LocalFileSystem` enabling deterministic injection of:
/// - one-shot missing `stat` (simulating `createIfAbsent` race condition)
/// - `FsEntryType::Other` special file `stat`
/// - extra `list_dir` entries (e.g. `FsEntryType::Other` / duplicate target)
/// - forced `write_text` backend error
struct MockWrapperFs {
    inner: Arc<LocalFileSystem>,
    stat_none_once: AtomicBool,
    force_other_type: AtomicBool,
    fail_write_msg: Mutex<Option<String>>,
    extra_list_dir: Mutex<Option<(String, Vec<FsDirEntry>)>>,
}

impl MockWrapperFs {
    fn new(root: &Path) -> Self {
        Self {
            inner: Arc::new(LocalFileSystem::new(LocalFileSystemConfig::new(root)).unwrap()),
            stat_none_once: AtomicBool::new(false),
            force_other_type: AtomicBool::new(false),
            fail_write_msg: Mutex::new(None),
            extra_list_dir: Mutex::new(None),
        }
    }
}

impl FileSystem for MockWrapperFs {
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError> {
        self.inner.resolve(path, opts)
    }

    fn process_path(&self, target: &FsTarget) -> String {
        self.inner.process_path(target)
    }

    fn process_path_from_host_path(&self, host_path: &str) -> Option<String> {
        self.inner.process_path_from_host_path(host_path)
    }

    fn file_url(&self, target: &FsTarget) -> String {
        self.inner.file_url(target)
    }

    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool {
        self.inner.contains(parent, child)
    }

    fn stat(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Option<FsInfo>, FsError> {
        if self.stat_none_once.swap(false, Ordering::SeqCst) {
            return Ok(None);
        }
        let mut info = self.inner.stat(target, abort)?;
        if self.force_other_type.load(Ordering::SeqCst) {
            if let Some(ref mut meta) = info {
                meta.entry_type = FsEntryType::Other;
            }
        }
        Ok(info)
    }

    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError> {
        self.inner.lstat(path, opts)
    }

    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError> {
        self.inner.read_text(target, abort)
    }

    fn stream_text(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<TextChunkStream, FsError> {
        self.inner.stream_text(target, abort)
    }

    fn read_bytes(
        &self,
        target: &FsTarget,
        max_bytes: usize,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        self.inner.read_bytes(target, max_bytes, abort)
    }

    fn read_byte_range(
        &self,
        target: &FsTarget,
        range: FsByteRange,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        self.inner.read_byte_range(target, range, abort)
    }

    fn list_dir(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<FsDirEntry>, FsError> {
        let mut entries = self.inner.list_dir(target, abort)?;
        if let Some((ref dir_path, ref extras)) = *self.extra_list_dir.lock().unwrap() {
            if target.display_path == *dir_path {
                entries.reverse();
                let mut combined = extras.clone();
                combined.extend(entries);
                return Ok(combined);
            }
        }
        Ok(entries)
    }

    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError> {
        if let Some(ref msg) = *self.fail_write_msg.lock().unwrap() {
            return Err(FsError::new(
                FsErrorCode::IoError,
                msg.clone(),
                "successful write",
                msg.clone(),
                "MockWrapperFs::write_text",
                "retry write",
            ));
        }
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
        self.inner.move_file(source, destination, options, abort)
    }

    fn patch_text(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.inner.patch_text(target, hunks, expected, abort)
    }
}

// ===========================================================================
// M2-009: Pure logic tests
// ===========================================================================

#[test]
fn m2_009_constants_and_config_validation() {
    assert_eq!(DEFAULT_MAX_OUTPUT_CHARS, 16_000);
    assert_eq!(
        TRUNCATED_MESSAGE,
        "<response clipped><NOTE>To save on context only part of this file has been shown to you. You should retry this tool after you have searched inside the file with `grep -n` in order to find the line numbers of what you are looking for.</NOTE>"
    );
    assert!(DEFAULT_DESCRIPTION
        .starts_with("Custom editing tool for viewing, creating and editing files\n"));
    assert!(DEFAULT_DESCRIPTION.contains(
        "* A null placeholder for a parameter unused by the selected command is treated as omitted. Required parameters still need values; omit `str_replace.new_str` rather than setting it to null when deleting a match"
    ));
    assert!(DEFAULT_DESCRIPTION.ends_with(
        "* The `new_str` parameter should contain the edited lines that should replace the `old_str`"
    ));

    // Default config is valid.
    let default_cfg = EditorConfig::default();
    assert_eq!(default_cfg.max_output_chars, 16_000);
    assert_eq!(default_cfg.description, DEFAULT_DESCRIPTION);
    assert!(default_cfg.validate().is_ok());

    // maxOutputChars == 0 rejected with structured error.
    let zero_err = EditorConfig::default()
        .with_max_output_chars(0)
        .validate()
        .unwrap_err();
    assert!(zero_err
        .message()
        .contains("maxOutputChars must be a positive safe integer"));
    assert_eq!(zero_err.wire_code(), "INVALID_CONFIG");
    let h_err = zero_err.to_harness_error();
    assert_eq!(h_err.code, ErrorCode::InvalidInput);
    assert!(!h_err.expected.is_empty());
    assert!(!h_err.found.is_empty());
    assert!(h_err.location.contains("index.ts:531-533"));
    assert!(!h_err.fix_hint.is_empty());

    // maxOutputChars > MAX_SAFE_INTEGER rejected on 64-bit targets.
    if (usize::MAX as u64) > MAX_SAFE_INTEGER {
        let too_big = EditorConfig::default()
            .with_max_output_chars((MAX_SAFE_INTEGER + 1) as usize)
            .validate()
            .unwrap_err();
        assert!(too_big
            .message()
            .contains("maxOutputChars must be a positive safe integer"));
    }

    // Empty / whitespace-only description rejected.
    let blank_err = EditorConfig::default()
        .with_description("   \t\n ")
        .validate()
        .unwrap_err();
    assert!(blank_err
        .message()
        .contains("description must be non-empty"));
    assert_eq!(blank_err.wire_code(), "INVALID_CONFIG");
}

#[test]
fn m2_009_maybe_truncate_boundaries_and_utf8_safety() {
    // At or below cap -> unchanged.
    assert_eq!(maybe_truncate("", 10), "");
    assert_eq!(maybe_truncate("hello", 5), "hello");
    assert_eq!(maybe_truncate("hello", 10), "hello");

    // Above cap -> prefix + TRUNCATED_MESSAGE.
    assert_eq!(
        maybe_truncate("abcdef", 3),
        format!("abc{TRUNCATED_MESSAGE}")
    );

    // Multi-byte UTF-8 (CJK + 4-byte emoji) never splits a character.
    let cjk = "你好世界测试";
    assert_eq!(maybe_truncate(cjk, 6), cjk);
    assert_eq!(maybe_truncate(cjk, 2), format!("你好{TRUNCATED_MESSAGE}"));

    let emojis = "a😀😀😀😀tail";
    let clipped = maybe_truncate(emojis, 3);
    assert_eq!(clipped, format!("a😀😀{TRUNCATED_MESSAGE}"));
    assert!(clipped.is_char_boundary(clipped.len()));
    assert!(!clipped.contains('\u{FFFD}'));
}

#[test]
fn m2_009_match_offsets_and_line_numbers() {
    // Empty search returns empty without looping.
    assert_eq!(match_offsets("abc", ""), Vec::<usize>::new());

    // Non-overlapping matches ("aaa" with "aa" -> only offset 0).
    assert_eq!(match_offsets("aaa", "aa"), vec![0]);
    assert_eq!(match_offsets("aaaa", "aa"), vec![0, 2]);

    // Multiple occurrences across lines & same line.
    let text = "same\nother\nsame";
    let offsets = match_offsets(text, "same");
    assert_eq!(offsets, vec![0, 11]);
    assert_eq!(line_numbers_at(text, &offsets), vec![1, 3]);

    let multi = "alpha\nbeta\nmiddle\nalpha\nbeta";
    let multi_offsets = match_offsets(multi, "alpha\nbeta");
    assert_eq!(line_numbers_at(multi, &multi_offsets), vec![1, 4]);

    let same_line = "same same";
    let same_offsets = match_offsets(same_line, "same");
    assert_eq!(line_numbers_at(same_line, &same_offsets), vec![1, 1]);

    // Multi-byte UTF-8 lines compute accurate 1-based line numbers.
    let utf8 = "第一行\n😀匹配\n第三行\n匹配";
    let utf8_offsets = match_offsets(utf8, "匹配");
    assert_eq!(line_numbers_at(utf8, &utf8_offsets), vec![2, 4]);
}

#[test]
fn m2_009_required_for_command_variants() {
    assert_eq!(
        required_for_command(Some("val"), "file_text", "create", true).unwrap(),
        "val"
    );
    assert_eq!(
        required_for_command(Some(""), "file_text", "create", true).unwrap(),
        ""
    );

    let missing = required_for_command(None, "file_text", "create", true).unwrap_err();
    assert_eq!(
        missing.message(),
        "Parameter `file_text` is required for command: create"
    );
    assert_eq!(missing.wire_code(), "INVALID_ARGS");

    let empty = required_for_command(Some(""), "old_str", "str_replace", false).unwrap_err();
    assert_eq!(
        empty.message(),
        "Parameter `old_str` is empty for command: str_replace"
    );
    assert_eq!(empty.wire_code(), "INVALID_ARGS");
}

#[test]
fn m2_009_format_file_view_all_branches() {
    // Full file with 6-column right-aligned cat -n formatting.
    let full = format_file_view("/repo/sample.txt", "one\ntwo\nthree\n", 16_000, None).unwrap();
    assert_eq!(
        full,
        "Here's the content of /repo/sample.txt with line numbers (which has a total of 4 lines):\n     1  one\n     2  two\n     3  three\n     4  \n"
    );

    // Empty file has 1 empty line; single "\n" has 2 empty lines.
    assert_eq!(
        format_file_view("/repo/empty.txt", "", 16_000, None).unwrap(),
        "Here's the content of /repo/empty.txt with line numbers (which has a total of 1 lines):\n     1  \n"
    );
    assert_eq!(
        format_file_view("/repo/nl.txt", "\n", 16_000, None).unwrap(),
        "Here's the content of /repo/nl.txt with line numbers (which has a total of 2 lines):\n     1  \n     2  \n"
    );

    // [start, -1] slices through EOF.
    let to_eof =
        format_file_view("/repo/sample.txt", "one\ntwo\nthree\n", 16_000, Some(&[2, -1])).unwrap();
    assert_eq!(
        to_eof,
        "Here's the content of /repo/sample.txt with line numbers (which has a total of 4 lines) with view_range=[2, -1]:\n     2  two\n     3  three\n     4  \n"
    );

    // Closed range [1, 2].
    let closed =
        format_file_view("/repo/plain.txt", "one\ntwo\nthree", 16_000, Some(&[1, 2])).unwrap();
    assert_eq!(
        closed,
        "Here's the content of /repo/plain.txt with line numbers (which has a total of 3 lines) with view_range=[1, 2]:\n     1  one\n     2  two\n"
    );

    // Wrong length.
    let bad_len = format_file_view("/repo/a.txt", "a\nb", 16_000, Some(&[1])).unwrap_err();
    assert_eq!(
        bad_len.message(),
        "Invalid `view_range`. It should be a list of two integers."
    );
    let bad_len3 = format_file_view("/repo/a.txt", "a\nb", 16_000, Some(&[1, 2, 3])).unwrap_err();
    assert_eq!(
        bad_len3.message(),
        "Invalid `view_range`. It should be a list of two integers."
    );

    // Out-of-range #1: initialLine < 1 or > total.
    let start_zero = format_file_view("/repo/a.txt", "a\nb\nc", 16_000, Some(&[0, 1])).unwrap_err();
    assert_eq!(
        start_zero.message(),
        "Invalid `view_range`: [0, 1]. Its first element `0` should be within the range of lines of the file: [1, 3]"
    );
    let start_high = format_file_view("/repo/a.txt", "a\nb\nc", 16_000, Some(&[4, 4])).unwrap_err();
    assert_eq!(
        start_high.message(),
        "Invalid `view_range`: [4, 4]. Its first element `4` should be within the range of lines of the file: [1, 3]"
    );

    // Out-of-range #2: finalLine > total.
    let end_high = format_file_view("/repo/a.txt", "a\nb\nc", 16_000, Some(&[1, 99])).unwrap_err();
    assert_eq!(
        end_high.message(),
        "Invalid `view_range`: [1, 99]. Its second element `99` should be smaller than the number of lines in the file: `3`"
    );

    // Out-of-range #3: finalLine != -1 && finalLine < initialLine.
    let reversed = format_file_view("/repo/a.txt", "a\nb\nc", 16_000, Some(&[2, 1])).unwrap_err();
    assert_eq!(
        reversed.message(),
        "Invalid `view_range`: [2, 1]. Its second element `1` should be larger or equal than its first `2`"
    );
    let neg_two = format_file_view("/repo/a.txt", "a\nb\nc", 16_000, Some(&[1, -2])).unwrap_err();
    assert_eq!(
        neg_two.message(),
        "Invalid `view_range`: [1, -2]. Its second element `-2` should be larger or equal than its first `1`"
    );

    // Truncation applies to full rendered view.
    let clipped = format_file_view("/repo/big.txt", &"x".repeat(100), 20, None).unwrap();
    assert!(clipped.contains("<response clipped>"));
}

#[test]
fn m2_009_directory_filtering_markers_and_sorting() {
    // Visibility filter matches upstream exact rules.
    assert!(is_visible_dir_entry("visible.txt"));
    assert!(is_visible_dir_entry("node_modules_old"));
    assert!(is_visible_dir_entry("__pycache__backup"));
    assert!(!is_visible_dir_entry(".hidden"));
    assert!(!is_visible_dir_entry(".git"));
    assert!(!is_visible_dir_entry("node_modules"));
    assert!(!is_visible_dir_entry("__pycache__"));

    // Type column markers.
    assert_eq!(dir_entry_type_marker(FsEntryType::Directory), 'd');
    assert_eq!(dir_entry_type_marker(FsEntryType::File), 'f');
    assert_eq!(dir_entry_type_marker(FsEntryType::Other), '?');

    // Pure sorting + header + clipping.
    let rows = vec![
        DirectoryListingRow {
            entry_type: FsEntryType::File,
            display_path: "/repo/z.txt".to_owned(),
        },
        DirectoryListingRow {
            entry_type: FsEntryType::Other,
            display_path: "/repo/fifo".to_owned(),
        },
        DirectoryListingRow {
            entry_type: FsEntryType::Directory,
            display_path: "/repo/a_dir".to_owned(),
        },
        DirectoryListingRow {
            entry_type: FsEntryType::File,
            display_path: "/repo/a_dir/child.rs".to_owned(),
        },
    ];
    let rendered = format_directory_listing("/repo", &rows, 16_000);
    assert_eq!(
        rendered,
        "Here're the files and directories up to 2 levels deep in /repo, excluding hidden items, node_modules, and Python cache directories:\n\
d\t/repo\n\
d\t/repo/a_dir\n\
f\t/repo/a_dir/child.rs\n\
?\t/repo/fifo\n\
f\t/repo/z.txt\n\n"
    );

    // Clipping applies to listing body inside header.
    let clipped = format_directory_listing("/repo", &rows, 10);
    assert!(clipped.starts_with(
        "Here're the files and directories up to 2 levels deep in /repo, excluding hidden items, node_modules, and Python cache directories:\n"
    ));
    assert!(clipped.contains("<response clipped>"));
}

// ===========================================================================
// M2-010: Presentation, schema, 4 commands, policy, dispatch tests
// ===========================================================================

#[test]
fn m2_010_present_editor_call_all_four_commands() {
    // view
    let view_args = EditorArgs {
        command: EditorCommand::View,
        path: "/workspace/a.txt".to_owned(),
        file_text: NullableArg::Null,
        insert_line: NullableArg::Null,
        new_str: NullableArg::Null,
        old_str: NullableArg::Null,
        view_range: NullableArg::Null,
    };
    assert_eq!(
        present_editor_call(&view_args),
        EditorCallView::Generic {
            card: "generic",
            title: "view /workspace/a.txt".to_owned(),
            kind: "read",
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: None,
            }],
        }
    );

    // create (with content & with omitted content)
    let mut create_args = EditorArgs::new(EditorCommand::Create, "/workspace/a.txt");
    create_args.file_text = NullableArg::Value("hello".to_owned());
    assert_eq!(
        present_editor_call(&create_args),
        EditorCallView::Diff {
            card: "diff",
            title: "create /workspace/a.txt".to_owned(),
            diffs: vec![EditorCallDiff {
                path: "/workspace/a.txt".to_owned(),
                old_text: None,
                new_text: "hello".to_owned(),
            }],
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: None,
            }],
        }
    );
    let create_empty = EditorArgs::new(EditorCommand::Create, "/workspace/empty.txt");
    assert_eq!(
        present_editor_call(&create_empty),
        EditorCallView::Diff {
            card: "diff",
            title: "create /workspace/empty.txt".to_owned(),
            diffs: vec![EditorCallDiff {
                path: "/workspace/empty.txt".to_owned(),
                old_text: None,
                new_text: "".to_owned(),
            }],
            locations: vec![EditorLocation {
                path: "/workspace/empty.txt".to_owned(),
                line: None,
            }],
        }
    );

    // str_replace (with strings & with omitted fields)
    let mut replace_args = EditorArgs::new(EditorCommand::StrReplace, "/workspace/a.txt");
    replace_args.old_str = NullableArg::Value("old".to_owned());
    replace_args.new_str = NullableArg::Value("new".to_owned());
    assert_eq!(
        present_editor_call(&replace_args),
        EditorCallView::Diff {
            card: "diff",
            title: "str_replace /workspace/a.txt".to_owned(),
            diffs: vec![EditorCallDiff {
                path: "/workspace/a.txt".to_owned(),
                old_text: Some("old".to_owned()),
                new_text: "new".to_owned(),
            }],
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: None,
            }],
        }
    );
    let replace_omitted = EditorArgs::new(EditorCommand::StrReplace, "/workspace/a.txt");
    assert_eq!(
        present_editor_call(&replace_omitted),
        EditorCallView::Diff {
            card: "diff",
            title: "str_replace /workspace/a.txt".to_owned(),
            diffs: vec![EditorCallDiff {
                path: "/workspace/a.txt".to_owned(),
                old_text: None,
                new_text: "".to_owned(),
            }],
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: None,
            }],
        }
    );

    // insert: null/omitted -> no line; 0 -> line 1; negative -> max(1, line+1) = 1; 5 -> line 6.
    let mut ins_null = EditorArgs::new(EditorCommand::Insert, "/workspace/a.txt");
    ins_null.insert_line = NullableArg::Null;
    assert_eq!(
        present_editor_call(&ins_null),
        EditorCallView::Generic {
            card: "generic",
            title: "insert /workspace/a.txt".to_owned(),
            kind: "edit",
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: None,
            }],
        }
    );

    let mut ins_zero = EditorArgs::new(EditorCommand::Insert, "/workspace/a.txt");
    ins_zero.insert_line = NullableArg::Value(0);
    assert_eq!(
        present_editor_call(&ins_zero),
        EditorCallView::Generic {
            card: "generic",
            title: "insert /workspace/a.txt".to_owned(),
            kind: "edit",
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: Some(1),
            }],
        }
    );

    let mut ins_neg = EditorArgs::new(EditorCommand::Insert, "/workspace/a.txt");
    ins_neg.insert_line = NullableArg::Value(-5);
    assert_eq!(
        present_editor_call(&ins_neg),
        EditorCallView::Generic {
            card: "generic",
            title: "insert /workspace/a.txt".to_owned(),
            kind: "edit",
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: Some(1),
            }],
        }
    );

    let mut ins_five = EditorArgs::new(EditorCommand::Insert, "/workspace/a.txt");
    ins_five.insert_line = NullableArg::Value(5);
    assert_eq!(
        present_editor_call(&ins_five),
        EditorCallView::Generic {
            card: "generic",
            title: "insert /workspace/a.txt".to_owned(),
            kind: "edit",
            locations: vec![EditorLocation {
                path: "/workspace/a.txt".to_owned(),
                line: Some(6),
            }],
        }
    );
}

#[test]
fn m2_010_tool_schema_caps_and_fs_tools_signature_unchanged() {
    let tmp = TempDir::new("schema");
    let (ctx, _) = setup_local(tmp.path(), false, None);

    // fs_tools retains its 4-tool signature (read, write, edit, apply_patch).
    let core_fs = fs_tools(ctx.clone());
    assert_eq!(core_fs.len(), 4);

    // str_replace_editor_tool rejects invalid config eagerly.
    assert!(str_replace_editor_tool(ctx.clone(), EditorConfig::default().with_max_output_chars(0))
        .is_err());
    assert!(
        str_replace_editor_tool(ctx.clone(), EditorConfig::default().with_description(" "))
            .is_err()
    );

    // Custom description + declared_caps = [Cap::Fs].
    let tool = str_replace_editor_tool(
        ctx,
        EditorConfig::default().with_description("custom editor description"),
    )
    .unwrap();
    assert_eq!(tool.name(), "str_replace_editor");
    assert_eq!(tool.description(), "custom editor description");
    assert_eq!(tool.declared_caps(), &[Cap::Fs]);

    // Schema JSON contains all 7 properties, no replace_all, and nullable oneOf definitions.
    assert!(!EDITOR_PARAMETERS_SCHEMA.contains("replace_all"));
    for field in [
        "\"command\"",
        "\"path\"",
        "\"file_text\"",
        "\"insert_line\"",
        "\"new_str\"",
        "\"old_str\"",
        "\"view_range\"",
    ] {
        assert!(
            EDITOR_PARAMETERS_SCHEMA.contains(field),
            "schema missing {field}"
        );
    }
    assert!(EDITOR_PARAMETERS_SCHEMA.contains("\"enum\":[\"view\",\"create\",\"str_replace\",\"insert\"]"));
}

#[test]
fn m2_010_four_commands_happy_path_null_placeholders_and_literal_replacement() {
    let tmp = TempDir::new("happy");
    let (ctx, _) = setup_local(tmp.path(), false, Some("owner-1"));
    let (svc, _sink, _disp, gate) = setup_service(ctx, EditorConfig::default());

    let sample = tmp.join_str("sample.txt");

    // create with null placeholders on unused fields.
    let res = dispatch_json(
        &svc,
        &gate,
        "c1",
        &format!(
            r#"{{"command":"create","path":"{sample}","file_text":"one\ntwo\nthree\n","insert_line":null,"new_str":null,"old_str":null,"view_range":null}}"#
        ),
    );
    assert!(res.is_success());
    assert_eq!(
        res.content()[0],
        format!("New file created successfully at: {sample}")
    );

    // view with null placeholders.
    let res = dispatch_json(
        &svc,
        &gate,
        "c2",
        &format!(
            r#"{{"command":"view","path":"{sample}","file_text":null,"insert_line":null,"new_str":null,"old_str":null,"view_range":null}}"#
        ),
    );
    assert!(res.is_success());
    assert!(res.content()[0].contains("     2  two"));

    // view with view_range=[2, -1].
    let res = dispatch_json(
        &svc,
        &gate,
        "c3",
        &format!(r#"{{"command":"view","path":"{sample}","view_range":[2,-1]}}"#),
    );
    assert!(res.is_success());
    assert_eq!(
        res.content()[0],
        format!(
            "Here's the content of {sample} with line numbers (which has a total of 4 lines) with view_range=[2, -1]:\n     2  two\n     3  three\n     4  \n"
        )
    );

    // str_replace with null placeholders on unused fields.
    let res = dispatch_json(
        &svc,
        &gate,
        "c4",
        &format!(
            r#"{{"command":"str_replace","path":"{sample}","old_str":"two","new_str":"TWO","file_text":null,"insert_line":null,"view_range":null}}"#
        ),
    );
    assert!(res.is_success());
    assert_eq!(
        res.content()[0],
        format!("The file {sample} has been edited successfully.")
    );

    // str_replace with omitted new_str deletes match.
    let res = dispatch_json(
        &svc,
        &gate,
        "c5",
        &format!(r#"{{"command":"str_replace","path":"{sample}","old_str":"TWO"}}"#),
    );
    assert!(res.is_success());

    // insert after line 1 with null placeholders.
    let res = dispatch_json(
        &svc,
        &gate,
        "c6",
        &format!(
            r#"{{"command":"insert","path":"{sample}","insert_line":1,"new_str":"between","file_text":null,"old_str":null,"view_range":null}}"#
        ),
    );
    assert!(res.is_success());
    assert_eq!(
        res.content()[0],
        format!("The file {sample} has been edited successfully.")
    );
    assert_eq!(
        fs::read_to_string(tmp.join("sample.txt")).unwrap(),
        "one\nbetween\n\nthree\n"
    );

    // Replacement text is written literally ($&, $$, etc.) and tabs outside edit are preserved.
    let literal = tmp.write("literal.txt", "before OLD after\n\tindented\n");
    let literal_str = literal.to_string_lossy().into_owned();
    let res = dispatch_json(
        &svc,
        &gate,
        "c7",
        &format!(
            r#"{{"command":"str_replace","path":"{literal_str}","old_str":"OLD","new_str":"$&|$`|$'|$$"}}"#
        ),
    );
    assert!(res.is_success());
    assert_eq!(
        fs::read_to_string(&literal).unwrap(),
        "before $&|$`|$'|$$ after\n\tindented\n"
    );

    // Mixed EOL verbatim match succeeds cleanly.
    let mixed = tmp.write("mixed.txt", "alpha\r\nbeta\nmiddle\nalpha\nbeta");
    let mixed_str = mixed.to_string_lossy().into_owned();
    let res = dispatch_json(
        &svc,
        &gate,
        "c8",
        &format!(
            r#"{{"command":"str_replace","path":"{mixed_str}","old_str":"alpha\r\nbeta","new_str":"replaced"}}"#
        ),
    );
    assert!(res.is_success());
    assert_eq!(
        fs::read_to_string(&mixed).unwrap(),
        "replaced\nmiddle\nalpha\nbeta"
    );

    // End-insert semantics on plain and trailing-newline files, plus insert_line=0,
    // multiline new_str, empty new_str, and empty file_text create.
    let empty_created = tmp.join_str("empty-created.txt");
    assert!(dispatch_json(
        &svc,
        &gate,
        "c8b",
        &format!(r#"{{"command":"create","path":"{empty_created}","file_text":""}}"#),
    )
    .is_success());
    assert_eq!(fs::read_to_string(tmp.join("empty-created.txt")).unwrap(), "");

    let plain = tmp.write("plain.txt", "one\ntwo");
    let plain_str = plain.to_string_lossy().into_owned();
    assert!(dispatch_json(
        &svc,
        &gate,
        "c9",
        &format!(r#"{{"command":"insert","path":"{plain_str}","insert_line":2,"new_str":"three"}}"#),
    )
    .is_success());
    assert_eq!(fs::read_to_string(&plain).unwrap(), "one\ntwo\nthree");

    // insert_line = 0 prepends before line 1 (supports multiline new_str).
    assert!(dispatch_json(
        &svc,
        &gate,
        "c9b",
        &format!(r#"{{"command":"insert","path":"{plain_str}","insert_line":0,"new_str":"zero-a\nzero-b"}}"#),
    )
    .is_success());
    assert_eq!(
        fs::read_to_string(&plain).unwrap(),
        "zero-a\nzero-b\none\ntwo\nthree"
    );

    // insert with empty string inserts a blank line.
    assert!(dispatch_json(
        &svc,
        &gate,
        "c9c",
        &format!(r#"{{"command":"insert","path":"{plain_str}","insert_line":1,"new_str":""}}"#),
    )
    .is_success());
    assert_eq!(
        fs::read_to_string(&plain).unwrap(),
        "zero-a\n\nzero-b\none\ntwo\nthree"
    );

    let trailing = tmp.write("trailing.txt", "one\n");
    let trailing_str = trailing.to_string_lossy().into_owned();
    assert!(dispatch_json(
        &svc,
        &gate,
        "c10",
        &format!(
            r#"{{"command":"insert","path":"{trailing_str}","insert_line":2,"new_str":"three"}}"#
        ),
    )
    .is_success());
    assert_eq!(fs::read_to_string(&trailing).unwrap(), "one\n\nthree");
}

#[test]
fn m2_010_view_directory_depth_two_filtering_and_other_entries() {
    let tmp = TempDir::new("dir");
    tmp.write("dir/visible.txt", "ok");
    tmp.write("dir/.hidden", "hidden");
    tmp.write("dir/nested/child.txt", "child");
    tmp.write("dir/nested/third/too-deep.txt", "deep");
    tmp.write("dir/node_modules/pkg/index.js", "dep");
    tmp.write("dir/node_modules_old/kept.js", "kept");
    tmp.write("dir/__pycache__/module.pyc", "cache");
    tmp.write("dir/__pycache__backup/kept.py", "kept");

    let wrapper = Arc::new(MockWrapperFs::new(tmp.path()));
    let dir_path = tmp.join_str("dir");
    let other_target = wrapper
        .resolve(&tmp.join_str("dir/other"), &FsResolveOptions::default())
        .unwrap();
    *wrapper.extra_list_dir.lock().unwrap() = Some((
        dir_path.clone(),
        vec![
            FsDirEntry {
                name: "same-target".to_owned(),
                entry_type: FsEntryType::Other,
                target: other_target.clone(),
                version: None,
                size: None,
            },
            FsDirEntry {
                name: "other".to_owned(),
                entry_type: FsEntryType::Other,
                target: other_target,
                version: None,
                size: None,
            },
        ],
    ));

    let ctx = FsToolContext::new(wrapper);
    let listing = view_path(&ctx, &dir_path, None, 10_000, None).unwrap();
    assert!(!listing.contains(".hidden"));
    assert!(!listing.contains("too-deep.txt"));
    assert!(!listing.contains("index.js"));
    assert!(!listing.contains("module.pyc"));
    assert!(listing.contains("node_modules_old/kept.js"));
    assert!(listing.contains("__pycache__backup/kept.py"));
    assert!(listing.contains("nested/child.txt"));
    assert!(listing.contains("?\t"));
    assert!(listing.starts_with(&format!(
        "Here're the files and directories up to 2 levels deep in {dir_path}, excluding hidden items, node_modules, and Python cache directories:\n"
    )));
}

#[test]
fn m2_010_all_error_branches_and_strict_json_validation() {
    let tmp = TempDir::new("errors");
    let ambiguous = tmp.write("ambiguous.txt", "same\nother\nsame");
    let ambiguous_str = ambiguous.to_string_lossy().into_owned();
    let empty = tmp.write("empty.txt", "");
    let empty_str = empty.to_string_lossy().into_owned();
    let three = tmp.write("three.txt", "one\ntwo\nthree");
    let three_str = three.to_string_lossy().into_owned();
    let dir = tmp.join("directory");
    fs::create_dir_all(&dir).unwrap();
    let dir_str = dir.to_string_lossy().into_owned();
    let missing_str = tmp.join_str("missing.txt");
    let new_str_path = tmp.join_str("new.txt");

    let (ctx, _) = setup_local(tmp.path(), false, Some("owner-1"));
    let (svc, _sink, _disp, gate) = setup_service(ctx, EditorConfig::default());

    // Exact str_replace not found & ambiguous messages.
    let not_found = dispatch_json(
        &svc,
        &gate,
        "e-nf",
        &format!(
            r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":"absent","new_str":"x"}}"#
        ),
    );
    assert!(not_found.is_error());
    assert_eq!(
        not_found.as_failure().unwrap().error.info.as_ref().unwrap().code,
        "FS_EDIT_NOT_FOUND"
    );
    assert!(not_found.content()[0]
        .contains(&format!("old_str `absent` did not appear verbatim in {ambiguous_str}")));

    let repeated = dispatch_json(
        &svc,
        &gate,
        "e-amb",
        &format!(
            r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":"same","new_str":"x"}}"#
        ),
    );
    assert!(repeated.is_error());
    assert_eq!(
        repeated.as_failure().unwrap().error.info.as_ref().unwrap().code,
        "FS_AMBIGUOUS_EDIT"
    );
    assert!(repeated.content()[0]
        .contains("Multiple occurrences of old_str `same` in lines [1, 3]. Please ensure it is unique"));

    // Relative path rejected with exact upstream suggestion.
    let rel = dispatch_json(
        &svc,
        &gate,
        "e-rel",
        r#"{"command":"view","path":"ambiguous.txt"}"#,
    );
    assert!(rel.is_error());
    assert_eq!(
        rel.as_failure().unwrap().error.info.as_ref().unwrap().code,
        "INVALID_ARGS"
    );
    assert!(rel.content()[0].contains(
        "The path ambiguous.txt is not an absolute path, it should start with `/`. Maybe you meant /ambiguous.txt?"
    ));

    // Comprehensive error matrix (matching upstream tests/tools.spec.ts:436-464).
    let cases: Vec<(String, &str, &str)> = vec![
        (r#"not-json"#.to_owned(), "ToolArgsError", "INVALID_ARGS"),
        (r#"[]"#.to_owned(), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":null,"path":"{ambiguous_str}"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"delete","path":"{ambiguous_str}"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (r#"{"command":"view","path":null}"#.to_owned(), "ToolArgsError", "INVALID_ARGS"),
        (r#"{"command":"view","path":123}"#.to_owned(), "ToolArgsError", "INVALID_ARGS"),
        (r#"{"command":"view","path":""}"#.to_owned(), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{missing_str}"}}"#), "FsError", "FS_NOT_FOUND"),
        (format!(r#"{{"command":"view","path":"{ambiguous_str}","view_range":[1]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{ambiguous_str}","view_range":[0,1]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{ambiguous_str}","view_range":[1.5,2]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{ambiguous_str}","view_range":[1,"2"]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{ambiguous_str}","view_range":"1,2"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{three_str}","view_range":[1,99]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{three_str}","view_range":[2,1]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"view","path":"{dir_str}","view_range":[1,1]}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"create","path":"{new_str_path}"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"create","path":"{new_str_path}","file_text":null}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"create","path":"{new_str_path}","file_text":42}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"create","path":"{ambiguous_str}","file_text":"overwrite"}}"#), "FsError", "FS_ALREADY_EXISTS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":null,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":"same","new_str":null}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":"","new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":true,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{ambiguous_str}","old_str":"same","new_str":123}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"str_replace","path":"{dir_str}","old_str":"a","new_str":"b"}}"#), "FsError", "FS_NOT_REGULAR_FILE"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":null,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":0,"new_str":null}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":-1,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":1.5,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":"1","new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{ambiguous_str}","insert_line":99,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{empty_str}","insert_line":2,"new_str":"x"}}"#), "ToolArgsError", "INVALID_ARGS"),
        (format!(r#"{{"command":"insert","path":"{dir_str}","insert_line":0,"new_str":"x"}}"#), "FsError", "FS_NOT_REGULAR_FILE"),
    ];

    for (idx, (payload, expected_name, expected_code)) in cases.iter().enumerate() {
        let res = dispatch_json(&svc, &gate, &format!("err-{idx}"), payload);
        assert!(res.is_error(), "expected error for payload: {payload}");
        let info = res
            .as_failure()
            .unwrap()
            .error
            .info
            .as_ref()
            .expect("ToolErrorInfo present");
        assert_eq!(
            (info.name.as_str(), info.code.as_str()),
            (*expected_name, *expected_code),
            "mismatch for payload: {payload}"
        );
    }

    // Ambiguous file was never mutated by any invalid call.
    assert_eq!(fs::read_to_string(&ambiguous).unwrap(), "same\nother\nsame");
}

#[test]
fn m2_010_observation_policy_read_before_edit_absence_recovery_and_stale_version() {
    let tmp = TempDir::new("policy");
    let existing = tmp.write("existing.txt", "before");
    let existing_str = existing.to_string_lossy().into_owned();
    let created_str = tmp.join_str("created.txt");
    let deleted = tmp.write("deleted.txt", "original");
    let deleted_str = deleted.to_string_lossy().into_owned();

    let (ctx, gate_opt) = setup_local(tmp.path(), true, Some("session-1"));
    let policy_gate = gate_opt.unwrap();

    // 1. Blind edit without prior view fails closed with FS_NOT_OBSERVED.
    let blind = replace_in_file(
        &ctx,
        &existing_str,
        Some("before"),
        &NullableArg::Value("after".to_owned()),
        None,
    )
    .unwrap_err();
    assert_eq!(blind.wire_code(), "FS_NOT_OBSERVED");
    assert_eq!(fs::read_to_string(&existing).unwrap(), "before");

    // 2. View observes Present -> str_replace succeeds -> insert succeeds -> create succeeds.
    assert!(view_path(&ctx, &existing_str, None, 16_000, None).is_ok());
    assert!(replace_in_file(
        &ctx,
        &existing_str,
        Some("before"),
        &NullableArg::Value("after".to_owned()),
        None,
    )
    .is_ok());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "after");

    assert!(insert_in_file(&ctx, &existing_str, Some(1), Some("tail"), None).is_ok());
    assert_eq!(fs::read_to_string(&existing).unwrap(), "after\ntail");

    assert!(create_file(&ctx, &created_str, Some("new"), None).is_ok());
    assert_eq!(fs::read_to_string(tmp.join("created.txt")).unwrap(), "new");

    // 3. Stale version conflict: external edit after view causes fail-closed FS_STALE_VERSION.
    fs::write(&existing, "after\ntail\nexternal").unwrap();
    let stale = replace_in_file(
        &ctx,
        &existing_str,
        Some("after"),
        &NullableArg::Value("OVERWRITE".to_owned()),
        None,
    )
    .unwrap_err();
    assert_eq!(stale.wire_code(), "FS_STALE_VERSION");
    assert_eq!(
        fs::read_to_string(&existing).unwrap(),
        "after\ntail\nexternal"
    );

    // 4. Failed view records Absent so create can recover after external deletion.
    assert!(view_path(&ctx, &deleted_str, None, 16_000, None).is_ok());
    fs::remove_file(&deleted).unwrap();

    let missing_view = view_path(&ctx, &deleted_str, None, 16_000, None).unwrap_err();
    assert_eq!(missing_view.wire_code(), "FS_NOT_FOUND");
    let target = ctx
        .fs
        .resolve(&deleted_str, &FsResolveOptions::default())
        .unwrap();
    assert_eq!(
        policy_gate.get(&FsObservationOwner::new("session-1").unwrap(), &target),
        Some(FsObservation::Absent)
    );

    let edit_after_absent = replace_in_file(
        &ctx,
        &deleted_str,
        Some("original"),
        &NullableArg::Value("edited".to_owned()),
        None,
    )
    .unwrap_err();
    assert_eq!(edit_after_absent.wire_code(), "FS_NOT_FOUND");

    assert!(create_file(&ctx, &deleted_str, Some("fresh"), None).is_ok());
    assert_eq!(fs::read_to_string(&deleted).unwrap(), "fresh");
}

#[test]
fn m2_010_create_race_special_file_and_backend_write_failure() {
    let tmp = TempDir::new("mock");
    let raced = tmp.write("raced.txt", "concurrent");
    let raced_str = raced.to_string_lossy().into_owned();

    // 1. File created after absence check -> createIfAbsent returns FS_NOT_OBSERVED -> mapped to FS_ALREADY_EXISTS.
    let wrapper = Arc::new(MockWrapperFs::new(tmp.path()));
    wrapper.stat_none_once.store(true, Ordering::SeqCst);
    let ctx = FsToolContext::new(wrapper.clone());

    let race_err = create_file(&ctx, &raced_str, Some("mine"), None).unwrap_err();
    assert_eq!(race_err.wire_code(), "FS_ALREADY_EXISTS");
    assert!(race_err
        .message()
        .contains(&format!("File already exists at: {raced_str}")));
    if let EditorError::Fs(fs_err) = &race_err {
        assert!(fs_err.cause.is_some());
    } else {
        panic!("expected EditorError::Fs");
    }
    assert_eq!(fs::read_to_string(&raced).unwrap(), "concurrent");

    // 2. Non-regular (FsEntryType::Other) rejected across view, str_replace, insert.
    wrapper.force_other_type.store(true, Ordering::SeqCst);
    let view_other = view_path(&ctx, &raced_str, None, 16_000, None).unwrap_err();
    assert_eq!(view_other.wire_code(), "FS_NOT_REGULAR_FILE");
    assert!(view_other
        .message()
        .contains("not a regular file or directory"));

    let rep_other = replace_in_file(
        &ctx,
        &raced_str,
        Some("concurrent"),
        &NullableArg::Value("x".to_owned()),
        None,
    )
    .unwrap_err();
    assert_eq!(rep_other.wire_code(), "FS_NOT_REGULAR_FILE");
    assert!(rep_other.message().contains("cannot edit"));

    let ins_other = insert_in_file(&ctx, &raced_str, Some(0), Some("x"), None).unwrap_err();
    assert_eq!(ins_other.wire_code(), "FS_NOT_REGULAR_FILE");
    assert!(ins_other.message().contains("cannot insert into"));
    wrapper.force_other_type.store(false, Ordering::SeqCst);

    // 3. Backend write failures propagate cleanly for str_replace and insert.
    *wrapper.fail_write_msg.lock().unwrap() = Some("backend write failed".to_owned());
    let rep_fail = replace_in_file(
        &ctx,
        &raced_str,
        Some("concurrent"),
        &NullableArg::Value("new".to_owned()),
        None,
    )
    .unwrap_err();
    assert_eq!(rep_fail.wire_code(), "FS_IO_ERROR");
    assert!(rep_fail.message().contains("backend write failed"));

    let ins_fail = insert_in_file(&ctx, &raced_str, Some(0), Some("new"), None).unwrap_err();
    assert_eq!(ins_fail.wire_code(), "FS_IO_ERROR");
    assert!(ins_fail.message().contains("backend write failed"));
}

#[test]
fn m2_010_cap_fs_denial_and_map_input_dispatch() {
    let tmp = TempDir::new("cap-gate");
    let sample = tmp.write("file.txt", "hello\nworld");
    let sample_str = sample.to_string_lossy().into_owned();

    let (ctx, _) = setup_local(tmp.path(), false, None);
    let (svc, sink, _disp, allow_gate) = setup_service(ctx.clone(), EditorConfig::default());

    // Without Cap::Fs, ToolsService denies dispatch (Invariant #2).
    let deny_gate = CapabilityGate::deny_all("editor-deny");
    let req = ToolExecutionRequest::new(
        ToolCallId::new("call-deny").unwrap(),
        "str_replace_editor",
        ToolInput::Text(format!(r#"{{"command":"view","path":"{sample_str}"}}"#)),
    );
    let denied = svc.dispatch(&req, &deny_gate).unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);

    // With Cap::Fs granted, ToolInput::Map also works cleanly and logs to sink (Invariant #1).
    let mut map = BTreeMap::new();
    map.insert("command".to_owned(), "view".to_owned());
    map.insert("path".to_owned(), sample_str.clone());
    map.insert("view_range".to_owned(), "[1, 2]".to_owned());
    let map_req = ToolExecutionRequest::new(
        ToolCallId::new("call-map").unwrap(),
        "str_replace_editor",
        ToolInput::Map(map),
    );
    let ok = svc.dispatch(&map_req, &allow_gate).unwrap();
    assert!(ok.is_success());
    assert!(ok.content()[0].contains("     1  hello\n     2  world"));
    assert!(sink.records().len() >= 2);

    // Direct execute_editor + parse_editor_args_json sanity check.
    let parsed = parse_editor_args_json(&format!(
        r#"{{"command":"view","path":"{sample_str}","view_range":[2,-1]}}"#
    ))
    .unwrap();
    let direct = execute_editor(&ctx, &EditorConfig::default(), &parsed, None).unwrap();
    assert!(direct.contains("     2  world"));
}

#[test]
fn m2_010_confined_local_fs_blocks_escape_via_seam() {
    let workspace = TempDir::new("confined-ws");
    let outside = TempDir::new("confined-outside");
    let secret = outside.write("outside.txt", "do not read");
    let secret_str = secret.to_string_lossy().into_owned();

    let fs: Arc<dyn FileSystem> =
        Arc::new(LocalFileSystem::new(LocalFileSystemConfig::confined(workspace.path())).unwrap());
    let ctx = FsToolContext::new(fs);

    let denied = view_path(&ctx, &secret_str, None, 16_000, None).unwrap_err();
    assert_eq!(denied.wire_code(), "FS_SANDBOX_DENIED");
}
