//! Comprehensive tests for `harness-fs` covering cards M2-003 and M2-004.
//!
//! Uses only local temporary directories; performs zero network I/O and proves that
//! external consumers operate purely through the public API without forging
//! `FsTargetKey` or `FsVersion`.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{MemoryToolSink, ToolExecutionRequest, ToolInput, ToolRegistry, ToolsService};
use harness_fs::{
    build_window, compute_hunk_diffs, edit_tool, execute_edit, execute_read, execute_write,
    expand_home_prefix_with, format_edit_output, format_read_output, format_write_output,
    fs_error_from_errno, fs_error_from_io, fs_tools, parse_edit_args, parse_read_args,
    parse_write_args, posix_errno, read_tool, remediate_fs_error, write_tool, EditInput,
    FileReadOutcome, FileSystem, FsByteRange, FsEditRequest, FsEntryType, FsError, FsErrorCode,
    FsMoveOptions, FsObservation, FsObservationOwner, FsPathEntryType, FsResolveOptions,
    FsToolContext, FsWriteIntent, FsWriteOperation, LocalFileSystem, LocalFileSystemConfig,
    ObservedStateGate, ReadInput, ReadToolCaps, ReadWindow, WriteInput, FS_ERROR_CODES,
    READ_LIMIT, READ_MAX_BYTES, READ_MAX_LINE_LENGTH, STREAM_MIN_SIZE,
};
use harness_types::ToolCallId;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let pid = std::process::id();
        let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!("harness-fs-{label}-{pid}-{nanos}-{seq}"));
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

fn local_fs(dir: &Path) -> LocalFileSystem {
    LocalFileSystem::new(LocalFileSystemConfig::new(dir)).expect("create LocalFileSystem")
}

// =========================================================================
// M2-003: Error taxonomy & errno classification
// =========================================================================

#[test]
fn all_16_fs_error_codes_are_unique_and_round_trip() {
    assert_eq!(FS_ERROR_CODES.len(), 16);
    let mut seen = BTreeSet::new();
    for code_str in FS_ERROR_CODES {
        assert!(seen.insert(code_str), "duplicate code {code_str}");
        let parsed = FsErrorCode::from_code_str(code_str)
            .unwrap_or_else(|| panic!("unrecognized FS_ERROR_CODES entry {code_str}"));
        assert_eq!(parsed.as_str(), code_str);
        assert_eq!(parsed.to_string(), code_str);
    }
    assert_eq!(FsErrorCode::from_code_str("FS_UNKNOWN_FAKE"), None);
}

#[test]
fn fs_error_is_structured_and_converts_to_harness_error() {
    let err = FsError::new(
        FsErrorCode::NotObserved,
        "cannot overwrite existing \"a.txt\" without reading it first",
        "prior observation",
        "unseen target",
        "harness-fs::local::check_write_target",
        "read the file first",
    );
    let display = err.to_string();
    assert!(display.contains("FS_NOT_OBSERVED"));
    assert!(display.contains("prior observation"));
    assert!(display.contains("unseen target"));
    assert!(display.contains("harness-fs::local::check_write_target"));
    assert!(display.contains("read the file first"));

    let he = err.to_harness_error();
    assert!(he.found.contains("FS_NOT_OBSERVED"));
    assert_eq!(he.fix_hint, "read the file first");
}

#[test]
fn errno_mapping_matches_upstream_dsh_errno_ts() {
    let e_noent = fs_error_from_errno("read", "/tmp/x", posix_errno::ENOENT, "no such file");
    assert_eq!(e_noent.code, FsErrorCode::NotFound);
    assert_eq!(e_noent.message, "cannot read \"/tmp/x\": not found");

    let e_notdir = fs_error_from_errno("stat", "/tmp/f/x", posix_errno::ENOTDIR, "not a dir");
    assert_eq!(e_notdir.code, FsErrorCode::NotFound);

    let e_acces = fs_error_from_errno("write", "/tmp/x", posix_errno::EACCES, "denied");
    assert_eq!(e_acces.code, FsErrorCode::PermissionDenied);
    assert_eq!(
        e_acces.message,
        "cannot write \"/tmp/x\": permission denied"
    );

    let e_perm = fs_error_from_errno("delete", "/tmp/x", posix_errno::EPERM, "not permitted");
    assert_eq!(e_perm.code, FsErrorCode::PermissionDenied);

    let e_isdir = fs_error_from_errno("read", "/tmp/dir", posix_errno::EISDIR, "is a dir");
    assert_eq!(e_isdir.code, FsErrorCode::NotRegularFile);
    assert_eq!(
        e_isdir.message,
        "cannot read \"/tmp/dir\": not a regular file"
    );

    // EEXIST and unknown errnos fall through to FS_IO_ERROR in upstream errno.ts
    let e_exist = fs_error_from_errno("link", "/tmp/x", posix_errno::EEXIST, "file exists");
    assert_eq!(e_exist.code, FsErrorCode::IoError);

    let e_unknown = fs_error_from_errno("read", "/tmp/x", 999, "custom fault");
    assert_eq!(e_unknown.code, FsErrorCode::IoError);
    assert!(e_unknown.message.contains("custom fault"));

    let io_not_found = io::Error::new(io::ErrorKind::NotFound, "missing");
    assert_eq!(
        fs_error_from_io("read", "a.txt", &io_not_found).code,
        FsErrorCode::NotFound
    );
    let io_perm = io::Error::new(io::ErrorKind::PermissionDenied, "denied");
    assert_eq!(
        fs_error_from_io("read", "a.txt", &io_perm).code,
        FsErrorCode::PermissionDenied
    );
}

// =========================================================================
// M2-003: Path resolution, home prefix, normalization, containment & .. escape
// =========================================================================

#[test]
fn expand_home_prefix_matches_upstream_rules() {
    assert_eq!(expand_home_prefix_with("~", Some("/home/alice")), "/home/alice");
    assert_eq!(
        expand_home_prefix_with("~/docs/a.txt", Some("/home/alice")),
        "/home/alice/docs/a.txt"
    );
    // ~user and mid-path ~ stay literal.
    assert_eq!(expand_home_prefix_with("~bob/file", Some("/home/alice")), "~bob/file");
    assert_eq!(expand_home_prefix_with("/tmp/~/file", Some("/home/alice")), "/tmp/~/file");
    assert_eq!(expand_home_prefix_with("~/x", None), "~/x");
}

#[test]
fn resolve_normalizes_paths_and_handles_parent_traversal_escape() {
    let outer = TempDir::new("resolve");
    let workspace = outer.path().join("workspace");
    let sub = workspace.join("sub");
    fs::create_dir_all(&sub).unwrap();
    fs::write(sub.join("hello.txt"), "hi").unwrap();
    fs::write(outer.path().join("outside.txt"), "secret-outside").unwrap();

    let fs_bare = local_fs(&workspace);
    let root_target = fs_bare.resolve(".", &FsResolveOptions::default()).unwrap();
    let t1 = fs_bare
        .resolve("./sub//./hello.txt", &FsResolveOptions::default())
        .unwrap();
    let t2 = fs_bare
        .resolve("sub/hello.txt", &FsResolveOptions::default())
        .unwrap();
    assert_eq!(t1.target_key, t2.target_key);
    assert!(fs_bare.contains(&root_target, &t1));

    // Parent traversal crossing a missing directory must fail loudly (upstream index.ts:567).
    let missing_dotdot = fs_bare.resolve("does-not-exist/../hello.txt", &FsResolveOptions::default());
    assert_eq!(missing_dotdot.unwrap_err().code, FsErrorCode::NotFound);

    // Blank path rejected.
    let blank = fs_bare.resolve("   ", &FsResolveOptions::default());
    assert_eq!(blank.unwrap_err().code, FsErrorCode::NotFound);

    // Path escaping workspace via `..` is NOT contained in workspace.
    let escaped = fs_bare
        .resolve("../outside.txt", &FsResolveOptions::default())
        .unwrap();
    assert!(!fs_bare.contains(&root_target, &escaped));

    // Sibling prefix directory `/.../workspace2` must NOT match `/.../workspace`.
    let sibling = outer.path().join("workspace2");
    fs::create_dir_all(&sibling).unwrap();
    let sibling_target = fs_bare
        .resolve(&sibling.to_string_lossy(), &FsResolveOptions::default())
        .unwrap();
    assert!(!fs_bare.contains(&root_target, &sibling_target));

    // Confined root rejects `..` escape directly in resolve() with FS_SANDBOX_DENIED.
    let fs_confined =
        LocalFileSystem::new(LocalFileSystemConfig::confined(&workspace)).unwrap();
    let denied = fs_confined.resolve("../outside.txt", &FsResolveOptions::default());
    assert_eq!(denied.unwrap_err().code, FsErrorCode::SandboxDenied);

    // Inside confined root succeeds.
    let allowed = fs_confined
        .resolve("sub/../sub/hello.txt", &FsResolveOptions::default())
        .unwrap();
    assert_eq!(allowed.target_key, t1.target_key);
}

#[cfg(unix)]
#[test]
fn symlinks_share_target_key_detected_by_lstat_and_blocked_by_confined_root() {
    let outer = TempDir::new("symlink");
    let workspace = outer.path().join("ws");
    fs::create_dir_all(&workspace).unwrap();
    let real_file = workspace.join("real.txt");
    fs::write(&real_file, "alpha").unwrap();
    let link_in_ws = workspace.join("alias.txt");
    symlink(&real_file, &link_in_ws).unwrap();

    let outside_file = outer.path().join("outside.txt");
    fs::write(&outside_file, "outside").unwrap();
    let escaping_link = workspace.join("escape.txt");
    symlink(&outside_file, &escaping_link).unwrap();

    let fs_bare = local_fs(&workspace);
    let t_real = fs_bare.resolve("real.txt", &FsResolveOptions::default()).unwrap();
    let t_alias = fs_bare.resolve("alias.txt", &FsResolveOptions::default()).unwrap();
    assert_eq!(t_real.target_key, t_alias.target_key);
    assert_ne!(t_real.display_path, t_alias.display_path);

    // lstat reports symlink without following; stat follows and reports regular file.
    let linfo = fs_bare
        .lstat("alias.txt", &FsResolveOptions::default())
        .unwrap()
        .unwrap();
    assert_eq!(linfo.entry_type, FsPathEntryType::Symlink);
    let sinfo = fs_bare.stat(&t_alias, None).unwrap().unwrap();
    assert_eq!(sinfo.entry_type, FsEntryType::File);

    // contains() rejects symlink pointing outside workspace.
    let ws_target = fs_bare.resolve(".", &FsResolveOptions::default()).unwrap();
    let t_escape = fs_bare.resolve("escape.txt", &FsResolveOptions::default()).unwrap();
    assert!(!fs_bare.contains(&ws_target, &t_escape));

    // Confined LocalFileSystem rejects symlink escape in resolve().
    let fs_confined =
        LocalFileSystem::new(LocalFileSystemConfig::confined(&workspace)).unwrap();
    let err = fs_confined
        .resolve("escape.txt", &FsResolveOptions::default())
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::SandboxDenied);
}

#[test]
fn file_url_and_host_path_mapping() {
    let tmp = TempDir::new("url");
    let fs_local = local_fs(tmp.path());
    let target = fs_local
        .resolve("hello world #1.txt", &FsResolveOptions::default())
        .unwrap();
    let url = fs_local.file_url(&target);
    assert!(url.starts_with("file:///"));
    assert!(url.contains("hello%20world%20%231.txt"));

    assert_eq!(
        fs_local.process_path_from_host_path("/a/b/../c"),
        Some("/a/c".to_owned())
    );
    assert_eq!(fs_local.process_path_from_host_path("relative/path"), None);
}

// =========================================================================
// M2-003: stat version, readText, streamText, readBytes, readByteRange, listDir
// =========================================================================

#[test]
fn stat_version_changes_on_write_and_absent_returns_none() {
    let tmp = TempDir::new("stat-ver");
    let fs_local = local_fs(tmp.path());
    let target = fs_local.resolve("item.txt", &FsResolveOptions::default()).unwrap();

    assert_eq!(fs_local.stat(&target, None).unwrap(), None);

    let w1 = fs_local.write_text(&target, "v1", None, None).unwrap();
    assert_eq!(w1.operation, FsWriteOperation::Create);
    let s1 = fs_local.stat(&target, None).unwrap().unwrap();
    assert_eq!(s1.version, w1.version);
    assert_eq!(s1.entry_type, FsEntryType::File);
    assert_eq!(s1.size, Some(2));

    let w2 = fs_local
        .write_text(&target, "v2 longer", None, None)
        .unwrap();
    assert_eq!(w2.operation, FsWriteOperation::Update);
    assert_ne!(w1.version, w2.version);
    let s2 = fs_local.stat(&target, None).unwrap().unwrap();
    assert_eq!(s2.version, w2.version);
    assert_eq!(s2.size, Some(9));
}

#[test]
fn read_text_rejects_binary_and_invalid_utf8_and_strips_bom() {
    let tmp = TempDir::new("read-text");
    let fs_local = local_fs(tmp.path());

    // Binary file with NUL byte -> FS_NOT_TEXT
    fs::write(tmp.path().join("bin.dat"), b"abc\x00def").unwrap();
    let t_bin = fs_local.resolve("bin.dat", &FsResolveOptions::default()).unwrap();
    assert_eq!(
        fs_local.read_text(&t_bin, None).unwrap_err().code,
        FsErrorCode::NotText
    );

    // Invalid UTF-8 -> FS_NOT_TEXT
    fs::write(tmp.path().join("bad.utf8"), &[0xFF, 0xFE, 0x41]).unwrap();
    let t_bad = fs_local.resolve("bad.utf8", &FsResolveOptions::default()).unwrap();
    assert_eq!(
        fs_local.read_text(&t_bad, None).unwrap_err().code,
        FsErrorCode::NotText
    );

    // UTF-8 BOM stripped
    fs::write(tmp.path().join("bom.txt"), "\u{FEFF}hello\n").unwrap();
    let t_bom = fs_local.resolve("bom.txt", &FsResolveOptions::default()).unwrap();
    assert_eq!(fs_local.read_text(&t_bom, None).unwrap(), "hello\n");

    // Directory -> FS_NOT_REGULAR_FILE
    let t_dir = fs_local.resolve(".", &FsResolveOptions::default()).unwrap();
    assert_eq!(
        fs_local.read_text(&t_dir, None).unwrap_err().code,
        FsErrorCode::NotRegularFile
    );
}

#[test]
fn stream_text_decodes_multibyte_across_64k_boundary_and_rejects_binary() {
    let tmp = TempDir::new("stream-text");
    let fs_local = local_fs(tmp.path());

    // Place a 4-byte emoji right across the 64 KiB boundary (65535 + 4 bytes).
    let mut big = "a".repeat(65535);
    big.push('🚀');
    big.push_str("\nend");
    let t_big = fs_local.resolve("big.txt", &FsResolveOptions::default()).unwrap();
    fs_local.write_text(&t_big, &big, None, None).unwrap();

    let streamed: String = fs_local
        .stream_text(&t_big, None)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .concat();
    assert_eq!(streamed, big);

    // Binary file fails during streaming with FS_NOT_TEXT.
    fs::write(tmp.path().join("bin.bin"), b"hello\0world").unwrap();
    let t_bin = fs_local.resolve("bin.bin", &FsResolveOptions::default()).unwrap();
    let stream_res: Result<Vec<_>, _> = fs_local.stream_text(&t_bin, None).unwrap().collect();
    assert_eq!(stream_res.unwrap_err().code, FsErrorCode::NotText);

    // Live abort stops streaming with FS_ABORTED.
    let abort = Arc::new(AtomicBool::new(true));
    let aborted = fs_local.stream_text_with_abort(&t_big, Some(abort));
    assert_eq!(aborted.err().unwrap().code, FsErrorCode::Aborted);
}

#[test]
fn read_bytes_enforces_max_bytes_and_read_byte_range_windows() {
    let tmp = TempDir::new("bytes");
    let fs_local = local_fs(tmp.path());
    let raw: Vec<u8> = (0u8..=19u8).collect();
    let target = fs_local.resolve("raw.bin", &FsResolveOptions::default()).unwrap();
    fs_local.write_bytes(&target, &raw, None, None).unwrap();

    // read_bytes within cap succeeds (including binary NUL byte at index 0).
    assert_eq!(fs_local.read_bytes(&target, 20, None).unwrap(), raw);
    // Exceeding cap fails with FS_TOO_LARGE.
    assert_eq!(
        fs_local.read_bytes(&target, 19, None).unwrap_err().code,
        FsErrorCode::TooLarge
    );

    // read_byte_range middle window.
    let mid = fs_local
        .read_byte_range(&target, FsByteRange { offset: 5, length: 4 }, None)
        .unwrap();
    assert_eq!(mid, vec![5, 6, 7, 8]);

    // Window spanning EOF returns shorter slice.
    let tail = fs_local
        .read_byte_range(&target, FsByteRange { offset: 17, length: 10 }, None)
        .unwrap();
    assert_eq!(tail, vec![17, 18, 19]);

    // Window past EOF returns empty.
    let past = fs_local
        .read_byte_range(&target, FsByteRange { offset: 100, length: 5 }, None)
        .unwrap();
    assert!(past.is_empty());

    // Zero-length window returns empty.
    let zero = fs_local
        .read_byte_range(&target, FsByteRange { offset: 0, length: 0 }, None)
        .unwrap();
    assert!(zero.is_empty());
}

#[test]
fn list_dir_sorts_entries_and_never_reads_file_contents() {
    let tmp = TempDir::new("listdir");
    fs::write(tmp.path().join("z.bin"), &[0x00, 0xFF, 0xFE]).unwrap();
    fs::write(tmp.path().join("a.txt"), "hello").unwrap();
    fs::create_dir(tmp.path().join("m_dir")).unwrap();

    let fs_local = local_fs(tmp.path());
    let root = fs_local.resolve(".", &FsResolveOptions::default()).unwrap();
    let entries = fs_local.list_dir(&root, None).unwrap();

    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["a.txt", "m_dir", "z.bin"]);
    assert_eq!(entries[0].entry_type, FsEntryType::File);
    assert_eq!(entries[0].size, Some(5));
    assert!(entries[0].version.is_some());
    assert_eq!(entries[1].entry_type, FsEntryType::Directory);
    assert_eq!(entries[1].size, None);
    assert_eq!(entries[2].entry_type, FsEntryType::File);
    assert_eq!(entries[2].size, Some(3));

    // Listing a regular file fails with FS_NOT_DIRECTORY.
    assert_eq!(
        fs_local.list_dir(&entries[0].target, None).unwrap_err().code,
        FsErrorCode::NotDirectory
    );
    // Listing absent path fails with FS_NOT_FOUND.
    let absent = fs_local.resolve("nope", &FsResolveOptions::default()).unwrap();
    assert_eq!(
        fs_local.list_dir(&absent, None).unwrap_err().code,
        FsErrorCode::NotFound
    );
}

// =========================================================================
// M2-003: write_text intents, atomic staging, edit_text, delete_file, move_file
// =========================================================================

#[test]
fn write_text_three_intents_diff_basis_and_atomic_cleanup() {
    let tmp = TempDir::new("write-intents");
    let fs_local = LocalFileSystem::new(
        LocalFileSystemConfig::new(tmp.path()).with_diff_basis_max_bytes(64),
    )
    .unwrap();
    let target = fs_local.resolve("doc.txt", &FsResolveOptions::default()).unwrap();

    // 1. CreateIfAbsent on new file succeeds.
    let created = fs_local
        .write_text(&target, "line1\r\nline2\r\n", Some(&FsWriteIntent::CreateIfAbsent), None)
        .unwrap();
    assert_eq!(created.operation, FsWriteOperation::Create);
    assert_eq!(created.before, None);
    assert_eq!(created.after, "line1\nline2\n"); // LF-normalized diff basis

    // CreateIfAbsent on existing file rejects with FS_NOT_OBSERVED.
    let dup = fs_local.write_text(
        &target,
        "clobber",
        Some(&FsWriteIntent::CreateIfAbsent),
        None,
    );
    assert_eq!(dup.unwrap_err().code, FsErrorCode::NotObserved);

    // 2. ReplaceIfVersion with matching version succeeds and captures LF-normalized `before`.
    let updated = fs_local
        .write_text(
            &target,
            "line1\nline3\n",
            Some(&FsWriteIntent::ReplaceIfVersion {
                version: created.version.clone(),
            }),
            None,
        )
        .unwrap();
    assert_eq!(updated.operation, FsWriteOperation::Update);
    assert_eq!(updated.before.as_deref(), Some("line1\nline2\n"));
    assert_eq!(updated.after, "line1\nline3\n");

    // ReplaceIfVersion with stale version fails with FS_STALE_VERSION.
    let stale = fs_local.write_text(
        &target,
        "stale",
        Some(&FsWriteIntent::ReplaceIfVersion {
            version: created.version.clone(),
        }),
        None,
    );
    assert_eq!(stale.unwrap_err().code, FsErrorCode::StaleVersion);

    // ReplaceIfVersion on absent file fails with FS_STALE_VERSION.
    let missing = fs_local.resolve("missing.txt", &FsResolveOptions::default()).unwrap();
    let stale_missing = fs_local.write_text(
        &missing,
        "x",
        Some(&FsWriteIntent::ReplaceIfVersion {
            version: created.version,
        }),
        None,
    );
    assert_eq!(stale_missing.unwrap_err().code, FsErrorCode::StaleVersion);

    // 3. Unconditional overwrite (`None`) succeeds; over-limit new text skips `before` basis (`None`).
    let over_limit = "x".repeat(64);
    let unc = fs_local
        .write_text(&target, &over_limit, None, None)
        .unwrap();
    assert_eq!(unc.operation, FsWriteOperation::Update);
    assert_eq!(unc.before, None);

    // Overwriting a prior binary file sets `before: None` without failing the write.
    let bin = fs_local.resolve("prior.bin", &FsResolveOptions::default()).unwrap();
    fs_local
        .write_bytes(&bin, b"\x00\x01\x02", None, None)
        .unwrap();
    let bin_overwrite = fs_local.write_text(&bin, "now text", None, None).unwrap();
    assert_eq!(bin_overwrite.operation, FsWriteOperation::Update);
    assert_eq!(bin_overwrite.before, None);
    assert_eq!(bin_overwrite.after, "now text");

    // No leftover `.tmpdir` staging directories remain.
    for entry in fs::read_dir(tmp.path()).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(!name.ends_with(".tmpdir"), "leaked staging dir: {name}");
    }
}

#[cfg(unix)]
#[test]
fn atomic_update_preserves_existing_file_mode() {
    let tmp = TempDir::new("preserve-mode");
    let file_path = tmp.path().join("script.sh");
    fs::write(&file_path, "#!/bin/sh\necho old\n").unwrap();
    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o755)).unwrap();

    let fs_local = local_fs(tmp.path());
    let target = fs_local.resolve("script.sh", &FsResolveOptions::default()).unwrap();
    fs_local
        .write_text(&target, "#!/bin/sh\necho new\n", None, None)
        .unwrap();

    let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o755);
}

#[test]
fn edit_text_handles_three_error_paths_replace_all_and_crlf() {
    let tmp = TempDir::new("edit-text");
    let fs_local = local_fs(tmp.path());
    let target = fs_local.resolve("crlf.txt", &FsResolveOptions::default()).unwrap();
    let w1 = fs_local
        .write_text(&target, "foo\r\nbar\r\nfoo\r\n", None, None)
        .unwrap();

    // Empty old_string -> FS_EDIT_NOT_FOUND.
    let e_empty = fs_local.edit_text(
        &target,
        &FsEditRequest {
            old_string: String::new(),
            new_string: "x".to_owned(),
            replace_all: false,
        },
        Some(&w1.version),
        None,
    );
    assert_eq!(e_empty.unwrap_err().code, FsErrorCode::EditNotFound);

    // Zero matches -> FS_EDIT_NOT_FOUND.
    let e_miss = fs_local.edit_text(
        &target,
        &FsEditRequest {
            old_string: "nope".to_owned(),
            new_string: "x".to_owned(),
            replace_all: false,
        },
        Some(&w1.version),
        None,
    );
    assert_eq!(e_miss.unwrap_err().code, FsErrorCode::EditNotFound);

    // Multiple matches without replace_all -> FS_AMBIGUOUS_EDIT.
    let e_ambig = fs_local.edit_text(
        &target,
        &FsEditRequest {
            old_string: "foo".to_owned(),
            new_string: "baz".to_owned(),
            replace_all: false,
        },
        Some(&w1.version),
        None,
    );
    assert_eq!(e_ambig.unwrap_err().code, FsErrorCode::AmbiguousEdit);

    // replace_all=true succeeds and preserves CRLF on disk while returning LF-normalized outcome.
    let edited = fs_local
        .edit_text(
            &target,
            &FsEditRequest {
                old_string: "foo\n".to_owned(),
                new_string: "baz\n".to_owned(),
                replace_all: true,
            },
            Some(&w1.version),
            None,
        )
        .unwrap();
    assert_eq!(edited.before, "foo\nbar\nfoo\n");
    assert_eq!(edited.after, "baz\nbar\nbaz\n");
    let raw_on_disk = fs::read_to_string(tmp.path().join("crlf.txt")).unwrap();
    assert_eq!(raw_on_disk, "baz\r\nbar\r\nbaz\r\n");

    // Stale version fails with FS_STALE_VERSION even if old_string wouldn't match.
    let stale = fs_local.edit_text(
        &target,
        &FsEditRequest {
            old_string: "does-not-exist".to_owned(),
            new_string: "x".to_owned(),
            replace_all: false,
        },
        Some(&w1.version),
        None,
    );
    assert_eq!(stale.unwrap_err().code, FsErrorCode::StaleVersion);
}

#[test]
fn delete_and_move_file_guards_and_same_target() {
    let tmp = TempDir::new("del-move");
    let fs_local = local_fs(tmp.path());

    let src = fs_local.resolve("src.txt", &FsResolveOptions::default()).unwrap();
    let dst = fs_local.resolve("dst.txt", &FsResolveOptions::default()).unwrap();
    let w_src = fs_local.write_text(&src, "hello\r\nworld\r\n", None, None).unwrap();

    // Moving to itself -> FS_SAME_TARGET.
    let same_err = fs_local
        .move_file(&src, &src, &FsMoveOptions::default(), None)
        .unwrap_err();
    assert_eq!(same_err.code, FsErrorCode::SameTarget);

    // Move to new destination with CreateIfAbsent succeeds and deletes source.
    let moved = fs_local
        .move_file(
            &src,
            &dst,
            &FsMoveOptions {
                expected_source: Some(w_src.version.clone()),
                expected_destination: Some(FsWriteIntent::CreateIfAbsent),
            },
            None,
        )
        .unwrap();
    assert!(moved.source_deleted());
    assert!(moved.source_failure().is_none());
    assert_eq!(moved.source_before.as_deref(), Some("hello\nworld\n"));
    assert_eq!(moved.destination.operation, FsWriteOperation::Create);
    assert_eq!(moved.destination.after, "hello\nworld\n");
    assert_eq!(fs_local.stat(&src, None).unwrap(), None);
    // CRLF preserved on destination disk file.
    assert_eq!(
        fs::read_to_string(tmp.path().join("dst.txt")).unwrap(),
        "hello\r\nworld\r\n"
    );

    // Guarded delete with stale version -> FS_STALE_VERSION.
    let stale_del = fs_local.delete_file(&dst, Some(&w_src.version), None);
    assert_eq!(stale_del.unwrap_err().code, FsErrorCode::StaleVersion);

    // Guarded delete with current version succeeds and returns bounded before basis.
    let del = fs_local
        .delete_file(&dst, Some(&moved.destination.version), None)
        .unwrap();
    assert_eq!(del.before.as_deref(), Some("hello\nworld\n"));
    assert_eq!(fs_local.stat(&dst, None).unwrap(), None);

    // Deleting a directory -> FS_NOT_REGULAR_FILE.
    let dir = fs_local.resolve(".", &FsResolveOptions::default()).unwrap();
    assert_eq!(
        fs_local.delete_file(&dir, None, None).unwrap_err().code,
        FsErrorCode::NotRegularFile
    );

    // Move onto existing destination: CreateIfAbsent -> FS_NOT_OBSERVED; ReplaceIfVersion -> Update.
    let s2 = fs_local.resolve("s2.txt", &FsResolveOptions::default()).unwrap();
    let d2 = fs_local.resolve("d2.txt", &FsResolveOptions::default()).unwrap();
    let ws2 = fs_local.write_text(&s2, "new-body\n", None, None).unwrap();
    let wd2 = fs_local.write_text(&d2, "old-body\n", None, None).unwrap();

    let blocked = fs_local
        .move_file(
            &s2,
            &d2,
            &FsMoveOptions {
                expected_source: Some(ws2.version.clone()),
                expected_destination: Some(FsWriteIntent::CreateIfAbsent),
            },
            None,
        )
        .unwrap_err();
    assert_eq!(blocked.code, FsErrorCode::NotObserved);

    let replaced = fs_local
        .move_file(
            &s2,
            &d2,
            &FsMoveOptions {
                expected_source: Some(ws2.version),
                expected_destination: Some(FsWriteIntent::ReplaceIfVersion {
                    version: wd2.version,
                }),
            },
            None,
        )
        .unwrap();
    assert!(replaced.source_deleted());
    assert_eq!(replaced.destination.operation, FsWriteOperation::Update);
    assert_eq!(replaced.destination.before.as_deref(), Some("old-body\n"));
    assert_eq!(replaced.destination.after, "new-body\n");
}

#[cfg(unix)]
#[test]
fn write_through_symlink_updates_target_and_keeps_symlink_intact() {
    let tmp = TempDir::new("write-symlink");
    let real = tmp.path().join("real.txt");
    let link = tmp.path().join("link.txt");
    fs::write(&real, "before\n").unwrap();
    symlink(&real, &link).unwrap();

    let fs_local = local_fs(tmp.path());
    let link_target = fs_local.resolve("link.txt", &FsResolveOptions::default()).unwrap();
    let res = fs_local
        .write_text(&link_target, "after\n", None, None)
        .unwrap();
    assert_eq!(res.operation, FsWriteOperation::Update);
    assert_eq!(res.before.as_deref(), Some("before\n"));
    assert_eq!(fs::read_to_string(&real).unwrap(), "after\n");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
}

#[test]
fn deferred_watch_and_patch_return_explicit_unsupported_and_respect_abort() {
    let tmp = TempDir::new("deferred");
    let fs_local = local_fs(tmp.path());
    let target = fs_local.resolve("a.txt", &FsResolveOptions::default()).unwrap();

    assert_eq!(
        fs_local.watch(&target, None).unwrap_err().code,
        FsErrorCode::IoError
    );
    assert_eq!(
        fs_local.patch_text(&target, None, None).unwrap_err().code,
        FsErrorCode::IoError
    );

    let abort = AtomicBool::new(true);
    assert_eq!(
        fs_local.watch(&target, Some(&abort)).unwrap_err().code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        fs_local
            .patch_text(&target, None, Some(&abort))
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
}

// =========================================================================
// M2-004: Observation policy, read/write/edit tools, diff, session-cwd, caps
// =========================================================================

#[test]
fn observation_policy_absent_authorizes_create_only_and_isolates_owners() {
    let tmp = TempDir::new("policy");
    let fs_local = local_fs(tmp.path());
    let gate = ObservedStateGate::new();

    let owner_a = FsObservationOwner::new("session-a").unwrap();
    let owner_b = FsObservationOwner::new("session-b").unwrap();
    assert_eq!(FsObservationOwner::new("   "), None);

    let target = fs_local.resolve("new.txt", &FsResolveOptions::default()).unwrap();

    // Unseen: write -> CreateIfAbsent, edit/delete -> FS_NOT_OBSERVED.
    assert_eq!(
        gate.write_intent(Some(&owner_a), &target),
        FsWriteIntent::CreateIfAbsent
    );
    assert_eq!(
        gate.edit_intent(Some(&owner_a), &target).unwrap_err().code,
        FsErrorCode::NotObserved
    );
    assert_eq!(
        gate.delete_intent(Some(&owner_a), &target)
            .unwrap_err()
            .code,
        FsErrorCode::NotObserved
    );

    // Absent observation: write -> CreateIfAbsent (guarded create allowed), edit/delete -> FS_NOT_FOUND.
    gate.observe(Some(&owner_a), &target, FsObservation::Absent);
    assert_eq!(
        gate.write_intent(Some(&owner_a), &target),
        FsWriteIntent::CreateIfAbsent
    );
    assert_eq!(
        gate.edit_intent(Some(&owner_a), &target).unwrap_err().code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        gate.delete_intent(Some(&owner_a), &target)
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );

    // Present observation for owner_a authorizes replace/edit for owner_a, NOT owner_b.
    let created = fs_local.write_text(&target, "hello", None, None).unwrap();
    gate.observe(
        Some(&owner_a),
        &target,
        FsObservation::Present {
            version: created.version.clone(),
        },
    );
    assert_eq!(
        gate.write_intent(Some(&owner_a), &target),
        FsWriteIntent::ReplaceIfVersion {
            version: created.version.clone()
        }
    );
    assert_eq!(
        gate.edit_intent(Some(&owner_a), &target).unwrap(),
        created.version
    );
    assert_eq!(
        gate.edit_intent(Some(&owner_b), &target).unwrap_err().code,
        FsErrorCode::NotObserved
    );

    // Clear drops all observations.
    gate.clear();
    assert_eq!(gate.get(&owner_a, &target), None);
}

#[test]
fn read_tool_renders_line_numbers_windows_truncation_and_rejects_dir_and_binary() {
    let tmp = TempDir::new("read-tool");
    let lines: Vec<String> = (1..=10).map(|i| format!("line-{i}")).collect();
    fs::write(tmp.path().join("sample.txt"), format!("{}\n", lines.join("\n"))).unwrap();
    fs::write(tmp.path().join("long.txt"), format!("{}\nsecond\n", "x".repeat(30))).unwrap();
    fs::write(tmp.path().join("bin.dat"), b"abc\0def").unwrap();
    fs::create_dir(tmp.path().join("subdir")).unwrap();

    let fs_arc = Arc::new(local_fs(tmp.path()));
    let policy = Arc::new(ObservedStateGate::new());
    let owner = FsObservationOwner::new("sess-read").unwrap();
    let ctx = FsToolContext::new(fs_arc)
        .with_policy(Arc::clone(&policy))
        .with_owner(owner.clone())
        .with_read_caps(ReadToolCaps {
            limit: 5,
            max_line_length: 10,
            max_bytes: 25,
            stream_min_size: 40, // triggers stream_text on sample.txt (>40 bytes)
        });

    // Offset + limit window with continuation footer.
    let res = execute_read(
        &ctx,
        &ReadInput {
            file_path: "sample.txt".to_owned(),
            offset: 2,
            limit: 3,
        },
    )
    .unwrap();
    assert_eq!(res.total_lines, 10);
    assert_eq!(res.lines.len(), 3);
    assert_eq!(res.lines[0].number, 2);
    assert_eq!(res.lines[0].text, "line-2");
    assert!(res.rendered.contains("<type>file</type>"));
    assert!(res.rendered.contains("2: line-2\n3: line-3\n4: line-4"));
    assert!(res
        .rendered
        .contains("(Showing lines 2-4 of 10. Use offset=5 to continue.)"));

    // Line length + byte-cap truncation still reports exact total_lines.
    let long_res = execute_read(
        &ctx,
        &ReadInput {
            file_path: "long.txt".to_owned(),
            offset: 1,
            limit: 5,
        },
    )
    .unwrap();
    assert_eq!(long_res.total_lines, 2);
    assert!(long_res.truncated_by_bytes);
    assert!(long_res.rendered.contains("(Output capped."));

    // Offset past EOF -> FS_NOT_FOUND.
    let oob = execute_read(
        &ctx,
        &ReadInput {
            file_path: "sample.txt".to_owned(),
            offset: 99,
            limit: 5,
        },
    );
    assert_eq!(oob.unwrap_err().code, FsErrorCode::NotFound);

    // Directory rejected -> FS_NOT_REGULAR_FILE.
    let dir_err = execute_read(
        &ctx,
        &ReadInput {
            file_path: "subdir".to_owned(),
            offset: 1,
            limit: 5,
        },
    )
    .unwrap_err();
    assert_eq!(dir_err.code, FsErrorCode::NotRegularFile);

    // Binary rejected -> FS_NOT_TEXT.
    let bin_err = execute_read(
        &ctx,
        &ReadInput {
            file_path: "bin.dat".to_owned(),
            offset: 1,
            limit: 5,
        },
    )
    .unwrap_err();
    assert_eq!(bin_err.code, FsErrorCode::NotText);

    // Missing file fails with FS_NOT_FOUND and records Absent observation.
    let abs_err = execute_read(
        &ctx,
        &ReadInput {
            file_path: "not-here.txt".to_owned(),
            offset: 1,
            limit: 5,
        },
    )
    .unwrap_err();
    assert_eq!(abs_err.code, FsErrorCode::NotFound);
    let abs_target = ctx
        .fs
        .resolve("not-here.txt", &FsResolveOptions::default())
        .unwrap();
    assert_eq!(policy.get(&owner, &abs_target), Some(FsObservation::Absent));

    // Verify default constants match upstream.
    assert_eq!(READ_LIMIT, 2000);
    assert_eq!(READ_MAX_LINE_LENGTH, 2000);
    assert_eq!(READ_MAX_BYTES, 50 * 1024);
    assert_eq!(STREAM_MIN_SIZE, 10 * 1024 * 1024);
}

#[test]
fn write_and_edit_tools_enforce_observation_policy_and_produce_diffs() {
    let tmp = TempDir::new("write-edit-tool");
    fs::write(tmp.path().join("existing.txt"), "alpha\nbeta\ngamma\n").unwrap();

    let fs_arc = Arc::new(local_fs(tmp.path()));
    let policy = Arc::new(ObservedStateGate::new());
    let owner = FsObservationOwner::new("sess-1").unwrap();
    let ctx = FsToolContext::new(fs_arc)
        .with_policy(Arc::clone(&policy))
        .with_owner(owner);

    // 1. Creating a brand-new file succeeds without prior read.
    let created = execute_write(
        &ctx,
        &WriteInput {
            file_path: "fresh.txt".to_owned(),
            content: "one\ntwo\n".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(created.operation, FsWriteOperation::Create);
    assert!(created.diffs.is_empty());
    assert!(created.rendered.contains("Created file"));

    // 2. Overwriting an unobserved existing file is rejected with remediated FS_NOT_OBSERVED.
    let unobserved_write = execute_write(
        &ctx,
        &WriteInput {
            file_path: "existing.txt".to_owned(),
            content: "clobbered\n".to_owned(),
        },
    )
    .unwrap_err();
    assert_eq!(unobserved_write.code, FsErrorCode::NotObserved);
    assert!(unobserved_write
        .message
        .contains("file has not been read — read the file, then retry"));

    // 3. Editing an unobserved existing file is rejected with remediated FS_NOT_OBSERVED.
    let unobserved_edit = execute_edit(
        &ctx,
        &EditInput {
            file_path: "existing.txt".to_owned(),
            old_string: "beta".to_owned(),
            new_string: "BETA".to_owned(),
            replace_all: false,
        },
    )
    .unwrap_err();
    assert_eq!(unobserved_edit.code, FsErrorCode::NotObserved);
    assert!(unobserved_edit
        .message
        .contains("read the file, then retry"));

    // 4. Read existing.txt, then overwrite succeeds with contextual diff hunks.
    let _ = execute_read(
        &ctx,
        &ReadInput {
            file_path: "existing.txt".to_owned(),
            offset: 1,
            limit: 100,
        },
    )
    .unwrap();
    let updated = execute_write(
        &ctx,
        &WriteInput {
            file_path: "existing.txt".to_owned(),
            content: "alpha\nBETA\ngamma\n".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(updated.operation, FsWriteOperation::Update);
    assert!(updated.rendered.contains("Updated file"));
    assert_eq!(updated.diffs.len(), 1);
    assert_eq!(
        updated.diffs[0].old_text.as_deref(),
        Some("alpha\nbeta\ngamma")
    );
    assert_eq!(updated.diffs[0].new_text, "alpha\nBETA\ngamma");

    // 5. Edit immediately after our own write succeeds (write recorded new observed version).
    let edited = execute_edit(
        &ctx,
        &EditInput {
            file_path: "existing.txt".to_owned(),
            old_string: "gamma".to_owned(),
            new_string: "GAMMA".to_owned(),
            replace_all: false,
        },
    )
    .unwrap();
    assert!(edited
        .rendered
        .contains("has been updated successfully."));
    assert_eq!(edited.diffs.len(), 1);
    assert!(edited.diffs[0].new_text.contains("GAMMA"));

    // 6. External modification makes our observed version stale -> remediated FS_STALE_VERSION.
    fs::write(tmp.path().join("existing.txt"), "external change\n").unwrap();
    let stale = execute_edit(
        &ctx,
        &EditInput {
            file_path: "existing.txt".to_owned(),
            old_string: "external".to_owned(),
            new_string: "mine".to_owned(),
            replace_all: false,
        },
    )
    .unwrap_err();
    assert_eq!(stale.code, FsErrorCode::StaleVersion);
    assert!(stale.message.contains("re-read the file, then retry"));
}

#[test]
fn session_cwd_resolves_relative_paths_against_session_directory() {
    let tmp = TempDir::new("session-cwd");
    let project_a = tmp.path().join("project-a");
    let project_b = tmp.path().join("project-b");
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();
    fs::write(project_b.join("note.txt"), "from-b\n").unwrap();

    let fs_arc = Arc::new(local_fs(&project_a));
    let ctx = FsToolContext::new(fs_arc).with_session_cwd(&project_b);

    let read = execute_read(
        &ctx,
        &ReadInput {
            file_path: "note.txt".to_owned(),
            offset: 1,
            limit: 10,
        },
    )
    .unwrap();
    assert_eq!(read.lines.len(), 1);
    assert_eq!(read.lines[0].text, "from-b");
}

#[test]
fn tool_definitions_enforce_cap_fs_validate_args_and_dispatch_end_to_end() {
    let tmp = TempDir::new("tool-dispatch");
    let fs_arc = Arc::new(local_fs(tmp.path()));
    let policy = Arc::new(ObservedStateGate::new());
    let owner = FsObservationOwner::new("sess-dispatch").unwrap();
    let ctx = FsToolContext::new(fs_arc)
        .with_policy(policy)
        .with_owner(owner);

    let tools = fs_tools(ctx.clone());
    assert_eq!(tools.len(), 3);
    for t in &tools {
        assert_eq!(t.declared_caps(), &[Cap::Fs]);
    }

    let sink = Arc::new(MemoryToolSink::new());
    let svc = ToolsService::new(sink);
    let mut disposables = Vec::new();
    for t in tools {
        disposables.push(svc.register(t).unwrap());
    }

    // Without Cap::Fs, ToolsService denies (Invariant #2).
    let denied_gate = CapabilityGate::deny_all("fs-test");
    let req_write = ToolExecutionRequest::new(
        ToolCallId::new("call-1").unwrap(),
        "write",
        ToolInput::Text(r#"{"file_path":"a.txt","content":"dup\ndup\n"}"#.to_owned()),
    );
    let err = svc.dispatch(&req_write, &denied_gate).unwrap_err();
    assert_eq!(err.code, harness_types::ErrorCode::CapabilityDenied);

    // With Cap::Fs granted, write -> edit ambiguous -> edit replace_all -> read all work.
    let gate = CapabilityGate::from_grants("fs-test", [Grant::new(vec!["test".to_owned()], [Cap::Fs])]);

    let write_res = svc.dispatch(&req_write, &gate).unwrap();
    assert!(write_res.is_success());
    assert!(write_res.content()[0].contains("Created file"));

    // Ambiguous edit returns structured FS_AMBIGUOUS_EDIT.
    let req_ambig = ToolExecutionRequest::new(
        ToolCallId::new("call-2").unwrap(),
        "edit",
        ToolInput::Text(
            r#"{"file_path":"a.txt","old_string":"dup","new_string":"one"}"#.to_owned(),
        ),
    );
    let ambig_res = svc.dispatch(&req_ambig, &gate).unwrap();
    let ambig_fail = ambig_res.as_failure().expect("expected ambiguous failure");
    assert_eq!(
        ambig_fail.error.info.as_ref().unwrap().code,
        "FS_AMBIGUOUS_EDIT"
    );

    // Zero-match edit returns structured FS_EDIT_NOT_FOUND.
    let req_not_found = ToolExecutionRequest::new(
        ToolCallId::new("call-2b").unwrap(),
        "edit",
        ToolInput::Text(
            r#"{"file_path":"a.txt","old_string":"nonexistent","new_string":"one"}"#.to_owned(),
        ),
    );
    let nf_res = svc.dispatch(&req_not_found, &gate).unwrap();
    assert_eq!(
        nf_res.as_failure().unwrap().error.info.as_ref().unwrap().code,
        "FS_EDIT_NOT_FOUND"
    );

    // replace_all=true succeeds.
    let req_replace = ToolExecutionRequest::new(
        ToolCallId::new("call-3").unwrap(),
        "edit",
        ToolInput::Text(
            r#"{"file_path":"a.txt","old_string":"dup","new_string":"one","replace_all":true}"#
                .to_owned(),
        ),
    );
    let edit_res = svc.dispatch(&req_replace, &gate).unwrap();
    assert!(edit_res.is_success());
    assert!(edit_res.content()[0].contains("All occurrences were successfully replaced."));
    assert!(edit_res.as_success().unwrap().value.contains("\"diffs\""));

    // read returns updated content.
    let req_read = ToolExecutionRequest::new(
        ToolCallId::new("call-4").unwrap(),
        "read",
        ToolInput::map([("file_path", "a.txt"), ("offset", "1"), ("limit", "10")]),
    );
    let read_res = svc.dispatch(&req_read, &gate).unwrap();
    assert!(read_res.is_success());
    assert!(read_res.content()[0].contains("1: one\n2: one"));
    assert!(read_res.content()[0].contains("(End of file - total 2 lines)"));

    for d in disposables {
        let _ = d.dispose();
    }

    // Also verify standalone tool constructors match names & caps.
    assert_eq!(read_tool(ctx.clone()).name(), "read");
    assert_eq!(write_tool(ctx.clone()).name(), "write");
    assert_eq!(edit_tool(ctx).name(), "edit");
}

#[test]
fn tool_argument_validation_and_pure_helpers() {
    // parse_read_args
    assert!(parse_read_args("   ", None, None, 2000).is_err());
    assert!(parse_read_args("a.txt", Some(0), None, 2000).is_err());
    assert!(parse_read_args("a.txt", Some(-1), None, 2000).is_err());
    assert!(parse_read_args("a.txt", Some(1), Some(0), 2000).is_err());
    assert!(parse_read_args("a.txt", Some(1), Some(2001), 2000).is_err());
    let ok_read = parse_read_args("a.txt", None, None, 500).unwrap();
    assert_eq!(ok_read.offset, 1);
    assert_eq!(ok_read.limit, 500);

    // parse_write_args allows empty content, rejects blank path.
    assert!(parse_write_args("", "x").is_err());
    assert_eq!(parse_write_args("a.txt", "").unwrap().content, "");

    // parse_edit_args rejects blank path, empty old_string, equal old/new.
    assert!(parse_edit_args(" ", "a", "b", None).is_err());
    assert!(parse_edit_args("a.txt", "", "b", None).is_err());
    assert!(parse_edit_args("a.txt", "same", "same", None).is_err());
    let ok_edit = parse_edit_args("a.txt", " ", "", None).unwrap();
    assert!(!ok_edit.replace_all);

    // Formatters match upstream envelopes.
    assert!(format_write_output("/p", FsWriteOperation::Create).contains("Created file"));
    assert!(format_write_output("/p", FsWriteOperation::Update).contains("Updated file"));
    assert!(format_edit_output("/p", false).contains("updated successfully."));
    assert!(format_edit_output("/p", true).contains("All occurrences"));

    // Empty file at offset=1 produces 0 lines and EOF footer.
    let empty_win = build_window(
        std::iter::empty(),
        &ReadWindow {
            offset: 1,
            limit: 10,
            max_line_length: 100,
            max_bytes: 1024,
        },
        "empty.txt",
    )
    .unwrap();
    assert_eq!(empty_win.total_lines, 0);
    assert!(empty_win.lines.is_empty());
    let rendered_empty = format_read_output(
        "/empty.txt",
        &FileReadOutcome {
            offset: 1,
            lines: empty_win.lines,
            total_lines: empty_win.total_lines,
            truncated_by_bytes: false,
        },
    );
    assert!(rendered_empty.contains("(End of file - total 0 lines)"));

    // compute_hunk_diffs splits scattered edits into separate hunks and returns empty for identical texts.
    assert!(compute_hunk_diffs("a.txt", "same\n", "same\n").is_empty());
    let before = (1..=20)
        .map(|i| format!("line{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut after_lines: Vec<String> = (1..=20).map(|i| format!("line{i}")).collect();
    after_lines[0] = "LINE1".to_owned();
    after_lines[19] = "LINE20".to_owned();
    let after = after_lines.join("\n");
    let hunks = compute_hunk_diffs("a.txt", &before, &after);
    assert_eq!(hunks.len(), 2);
    assert!(hunks[0].new_text.contains("LINE1"));
    assert!(hunks[1].new_text.contains("LINE20"));

    // Pure insertion yields old_text: None.
    let ins = compute_hunk_diffs("new.txt", "", "hello\nworld");
    assert_eq!(ins.len(), 1);
    assert_eq!(ins[0].old_text, None);
    assert_eq!(ins[0].new_text, "hello\nworld");

    // remediate_fs_error leaves non-guarded errors untouched.
    let other = FsError::new(
        FsErrorCode::EditNotFound,
        "missing",
        "match",
        "none",
        "test",
        "fix",
    );
    assert_eq!(remediate_fs_error(other.clone(), "a.txt"), other);
}
