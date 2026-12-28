//! Integration and contract tests for `harness-fs::exec_host` (M2-014 / M2-015 / M2-016).
//!
//! Adapted from:
//! - `upstream/dsh/packages/fs/fs-exec-host/tests/exec-host.spec.ts`
//! - `upstream/dsh/packages/fs/fs-exec-host/tests/edit-cases.spec.ts`
//!
//! Uses only local temporary directories and in-process/fake runners (zero network calls).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use harness_exec::SandboxExecutionPolicy;
use harness_fs::{
    bounded_read_bytes_limit, exec_host_path_of, fits_message_text, is_unavailable_code,
    map_run_error, message_text_capacity, parse_patch, request_subject, stream_chunk_length,
    ExecHostFileRunner, ExecHostFileSystem, ExecHostFiles, ExecHostHandle, ExecHostLimits,
    ExecHostReadRegularOptions, ExecHostRemoteFailure, ExecHostRunError, ExecHostRunOptions,
    FileOperationInfo, FileOperationLoadDestination, FileOperationOp, FileOperationRequest,
    FileOperationResult, FileOperationWriteContent, FileSystem, FsByteRange, FsEditRequest,
    FsEntryType, FsError, FsErrorCode, FsMoveOptions, FsPathEntryType, FsResolveOptions,
    FsWatchEvent, FsWriteIntent, FsWriteOperation, LocalExecHostFileRunner, LocalFileSystem,
    LocalFileSystemConfig, PatchHunk, PatchOperation, RegularReadResult,
    EXEC_HOST_MESSAGE_MARGIN_BYTES, EXEC_HOST_RUN_FAILED, EXEC_HOST_STREAM_MAX_CHUNK_BYTES,
    FS_ERROR_CODES, SANDBOX_DENIED, SANDBOX_UNAVAILABLE, UNAVAILABLE_CODES,
};

const TEST_MAX_MESSAGE_BYTES: usize = 64 * 1024;
static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw = std::env::temp_dir().join(format!(
            "harness-fs-exec-host-{tag}-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&raw).unwrap();
        let path = fs::canonicalize(&raw).unwrap();
        Self { path }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o700));
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn hunks(body: &str) -> Vec<PatchHunk> {
    let ops = parse_patch(&format!(
        "*** Begin Patch\n*** Update File: f\n{body}\n*** End Patch"
    ))
    .expect("valid test patch");
    match ops.into_iter().next() {
        Some(PatchOperation::Update { hunks, .. }) => hunks,
        other => panic!("expected update operation, got {other:?}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedRun {
    op: FileOperationOp,
    sandbox: Option<SandboxExecutionPolicy>,
}

type BeforeHook = Box<dyn Fn(&FileOperationRequest) -> Result<(), ExecHostRunError> + Send + Sync>;

struct SpyRunner {
    inner: LocalExecHostFileRunner,
    runs: Arc<Mutex<Vec<RecordedRun>>>,
    before: Option<BeforeHook>,
}

impl SpyRunner {
    fn new(
        cwd: &Path,
        limits: ExecHostLimits,
        runs: Arc<Mutex<Vec<RecordedRun>>>,
        before: Option<BeforeHook>,
    ) -> Self {
        Self {
            inner: LocalExecHostFileRunner::new(cwd, limits).unwrap(),
            runs,
            before,
        }
    }
}

impl ExecHostFileRunner for SpyRunner {
    fn limits(&self) -> ExecHostLimits {
        self.inner.limits()
    }

    fn run(
        &self,
        handle: &ExecHostHandle,
        request: &FileOperationRequest,
        options: ExecHostRunOptions<'_>,
    ) -> Result<FileOperationResult, ExecHostRunError> {
        self.runs.lock().unwrap().push(RecordedRun {
            op: request.op(),
            sandbox: options.sandbox.cloned(),
        });
        if let Some(before) = &self.before {
            before(request)?;
        }
        self.inner.run(handle, request, options)
    }
}

struct StubRunner {
    limits: ExecHostLimits,
    calls: Arc<AtomicUsize>,
    handler: Box<
        dyn Fn(
                &ExecHostHandle,
                &FileOperationRequest,
                ExecHostRunOptions<'_>,
            ) -> Result<FileOperationResult, ExecHostRunError>
            + Send
            + Sync,
    >,
}

impl ExecHostFileRunner for StubRunner {
    fn limits(&self) -> ExecHostLimits {
        self.limits
    }

    fn run(
        &self,
        handle: &ExecHostHandle,
        request: &FileOperationRequest,
        options: ExecHostRunOptions<'_>,
    ) -> Result<FileOperationResult, ExecHostRunError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        (self.handler)(handle, request, options)
    }
}

fn local_exec_fs(cwd: &Path, max_message_bytes: usize, handle: &str) -> ExecHostFileSystem {
    let runner = Arc::new(
        LocalExecHostFileRunner::new(cwd, ExecHostLimits::new(max_message_bytes)).unwrap(),
    );
    let factory = ExecHostFiles::new(runner);
    factory.files(ExecHostHandle::new(handle).unwrap())
}

#[test]
fn resolve_lstat_namespace_and_watch_default() {
    let dir = TempDirGuard::new("resolve");

    // Constructor & files(handle) contact no execution host (index.ts:159-175).
    let calls = Arc::new(AtomicUsize::new(0));
    let stub = Arc::new(StubRunner {
        limits: ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        calls: Arc::clone(&calls),
        handler: Box::new(|_, _, _| Err(ExecHostRunError::coded("EXEC_HOST_UNREACHABLE", "unused"))),
    });
    let factory = ExecHostFiles::new(stub);
    let _remote = factory.files(ExecHostHandle::new("build-host").unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Handle validation rejects empty, whitespace, and NUL.
    assert!(ExecHostHandle::new("").is_err());
    assert!(ExecHostHandle::new("   ").is_err());
    assert!(ExecHostHandle::new("host\0bad").is_err());

    let files_a = local_exec_fs(dir.path(), TEST_MAX_MESSAGE_BYTES, "build-host");
    let files_b = local_exec_fs(dir.path(), TEST_MAX_MESSAGE_BYTES, "gpu-host");
    let local = LocalFileSystem::new(LocalFileSystemConfig::new(dir.path())).unwrap();

    fs::write(dir.join("real.txt"), "x").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("real.txt"), dir.join("link.txt")).unwrap();

    #[cfg(unix)]
    {
        let target = files_a
            .resolve("link.txt", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        let real_str = dir.join("real.txt").to_string_lossy().into_owned();
        let link_str = dir.join("link.txt").to_string_lossy().into_owned();
        assert_eq!(target.display_path, link_str);
        assert_eq!(files_a.process_path(&target), real_str);
        assert_eq!(exec_host_path_of(&target), real_str);

        let direct = files_a.resolve(&real_str, &FsResolveOptions::default()).unwrap();
        assert_eq!(direct.target_key, target.target_key);

        // Different exec hosts and local provider never share target keys.
        let other_host = files_b
            .resolve("real.txt", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        let local_target = local
            .resolve("real.txt", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        assert_ne!(target.target_key, other_host.target_key);
        assert_ne!(target.target_key, local_target.target_key);
        assert_ne!(other_host.target_key, local_target.target_key);

        // Containment respects exec-host handle namespace.
        let root_a = files_a
            .resolve(".", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        assert!(files_a.contains(&root_a, &target));
        assert!(!files_a.contains(&root_a, &other_host));
        assert!(!files_a.contains(&root_a, &local_target));

        // lstat distinguishes symlink, file, absent, and file/child.
        assert_eq!(
            files_a
                .lstat("link.txt", &FsResolveOptions::with_cwd(dir.path()))
                .unwrap()
                .unwrap()
                .entry_type,
            FsPathEntryType::Symlink
        );
        let real_lstat = files_a
            .lstat("real.txt", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap()
            .unwrap();
        assert_eq!(real_lstat.entry_type, FsPathEntryType::File);
        assert_eq!(real_lstat.size, Some(1));
        assert!(files_a
            .lstat("missing", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap()
            .is_none());
        assert!(files_a
            .lstat("real.txt/child", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap()
            .is_none());

        // Missing file under linked missing directory preserves ancestor realpath.
        fs::create_dir(dir.join("real_dir")).unwrap();
        std::os::unix::fs::symlink(dir.join("real_dir"), dir.join("alias")).unwrap();
        let nested = files_a
            .resolve("alias/new/file.txt", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        assert_eq!(
            files_a.process_path(&nested),
            dir.join("real_dir/new/file.txt").to_string_lossy()
        );
        assert_eq!(
            nested.display_path,
            dir.join("alias/new/file.txt").to_string_lossy()
        );
    }

    // `~` is NOT expanded on an exec host (resolved literally under cwd).
    let tilde = files_a
        .resolve("~/notes.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        tilde.display_path,
        dir.join("~/notes.txt").to_string_lossy()
    );

    // Empty paths and paths through a regular file fail with FS_NOT_FOUND.
    assert_eq!(
        files_a
            .resolve("  ", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        files_a
            .lstat(" ", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap_err()
            .code,
        FsErrorCode::NotFound
    );
    let through_file = files_a
        .resolve("real.txt/child", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap_err();
    assert_eq!(through_file.code, FsErrorCode::NotFound);
    assert!(
        through_file
            .message
            .contains("a parent path segment is not a directory"),
        "unexpected message: {}",
        through_file.message
    );

    // `process_path_from_host_path` stays None, and `watch` stays seam default FS_IO_ERROR.
    assert!(files_a.process_path_from_host_path("/tmp/x").is_none());
    let target = files_a
        .resolve("real.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let watch_err = files_a
        .watch(&target, Box::new(|_: FsWatchEvent| {}), None)
        .unwrap_err();
    assert_eq!(watch_err.code, FsErrorCode::IoError);

    let aborted = AtomicBool::new(true);
    let watch_abort_err = files_a
        .watch(&target, Box::new(|_: FsWatchEvent| {}), Some(&aborted))
        .unwrap_err();
    assert_eq!(watch_abort_err.code, FsErrorCode::Aborted);
}

#[test]
fn stat_reads_stream_read_regular_bytes_and_list_dir() {
    let dir = TempDirGuard::new("reads");
    let runs = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::new(SpyRunner::new(
        dir.path(),
        ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        Arc::clone(&runs),
        None,
    ));
    let files = ExecHostFiles::new(spy).files(ExecHostHandle::new("build-host").unwrap());

    // stat: file, directory, absent, other (/dev/null on Unix).
    fs::write(dir.join("a.txt"), "hello").unwrap();
    let target_a = files
        .resolve("a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let info = files.stat(&target_a, None).unwrap().unwrap();
    assert_eq!(info.entry_type, FsEntryType::File);
    assert_eq!(info.size, Some(5));

    let dir_target = files
        .resolve(".", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files.stat(&dir_target, None).unwrap().unwrap().entry_type,
        FsEntryType::Directory
    );
    let missing_target = files
        .resolve("missing", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert!(files.stat(&missing_target, None).unwrap().is_none());

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/dev/null", dir.join("null")).unwrap();
        let null_target = files
            .resolve("null", &FsResolveOptions::with_cwd(dir.path()))
            .unwrap();
        assert_eq!(
            files.stat(&null_target, None).unwrap().unwrap().entry_type,
            FsEntryType::Other
        );
    }

    // read_text & stream_text with UTF-8 + BOM stripping.
    fs::write(dir.join("utf8.txt"), "\u{FEFF}héllo\r\n").unwrap();
    let utf8_target = files
        .resolve("utf8.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(files.read_text(&utf8_target, None).unwrap(), "héllo\r\n");
    let streamed: Vec<String> = files
        .stream_text(&utf8_target, None)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(streamed, vec!["héllo\r\n".to_owned()]);

    // Lazy split-UTF-8 streaming beyond message limit (exec-host.spec.ts:182-198).
    runs.lock().unwrap().clear();
    let long_target = files
        .resolve("long", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let prefix = "a".repeat(TEST_MAX_MESSAGE_BYTES - 4097);
    let full = format!("{prefix}𐐷tail");
    fs::write(dir.join("long"), &full).unwrap();

    let mut chunks = files.stream_text(&long_target, None).unwrap();
    // Creating stream issues zero byteRange runs until pulled.
    assert_eq!(
        runs.lock().unwrap().iter().map(|r| r.op).collect::<Vec<_>>(),
        vec![FileOperationOp::Resolve]
    );
    assert_eq!(chunks.next().unwrap().unwrap(), prefix);
    assert_eq!(
        runs.lock().unwrap().iter().map(|r| r.op).collect::<Vec<_>>(),
        vec![FileOperationOp::Resolve, FileOperationOp::ByteRange]
    );
    assert_eq!(chunks.next().unwrap().unwrap(), "𐐷tail");
    assert!(chunks.next().is_none());
    assert_eq!(
        runs.lock().unwrap().iter().map(|r| r.op).collect::<Vec<_>>(),
        vec![
            FileOperationOp::Resolve,
            FileOperationOp::ByteRange,
            FileOperationOp::ByteRange
        ]
    );

    // Binary NUL and unfinished trailing UTF-8 sequence rejected with FS_NOT_TEXT.
    for bad_bytes in [&[0u8][..], &[0xe2u8, 0x82][..], &[0xffu8, 0xfe][..]] {
        fs::write(dir.join("long"), bad_bytes).unwrap();
        let mut iter = files.stream_text(&long_target, None).unwrap();
        let err = iter.next().unwrap().unwrap_err();
        assert_eq!(err.code, FsErrorCode::NotText);
        assert!(iter.next().is_none());
    }

    // Late NUL beyond 8192 bytes accepted by read_text and stream_text, rejected by edit_text.
    let late_nul = format!("{}\0tail", "a".repeat(8192));
    fs::write(dir.join("late-nul.txt"), &late_nul).unwrap();
    let late_target = files
        .resolve("late-nul.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(files.read_text(&late_target, None).unwrap().len(), 8197);
    let late_stream: String = files
        .stream_text(&late_target, None)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .concat();
    assert_eq!(late_stream.len(), 8197);
    let edit_err = files
        .edit_text(
            &late_target,
            &FsEditRequest {
                old_string: "tail".to_owned(),
                new_string: "end".to_owned(),
                replace_all: false,
            },
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(edit_err.code, FsErrorCode::NotText);

    // read_regular all 4 variants + oversized FS_TOO_LARGE.
    fs::create_dir(dir.join("sub")).unwrap();
    fs::write(dir.join("sub/a.txt"), "hello").unwrap();
    fs::write(dir.join("big"), "x".repeat(TEST_MAX_MESSAGE_BYTES / 2)).unwrap();

    match files
        .read_regular("a.txt", &ExecHostReadRegularOptions::with_cwd(dir.join("sub")))
        .unwrap()
    {
        RegularReadResult::File {
            target,
            info,
            content,
        } => {
            assert_eq!(
                files.process_path(&target),
                dir.join("sub/a.txt").to_string_lossy()
            );
            assert_eq!(info.entry_type, FsEntryType::File);
            assert_eq!(info.size, Some(5));
            assert_eq!(content, "hello");
        }
        other => panic!("expected File variant, got {other:?}"),
    }

    match files
        .read_regular("missing.txt", &ExecHostReadRegularOptions::with_cwd(dir.path()))
        .unwrap()
    {
        RegularReadResult::Absent { target } => {
            assert_eq!(
                files.process_path(&target),
                dir.join("missing.txt").to_string_lossy()
            );
        }
        other => panic!("expected Absent variant, got {other:?}"),
    }

    match files
        .read_regular("sub", &ExecHostReadRegularOptions::with_cwd(dir.path()))
        .unwrap()
    {
        RegularReadResult::NotFile { info, .. } => {
            assert_eq!(info.entry_type, FsEntryType::Directory);
        }
        other => panic!("expected NotFile variant, got {other:?}"),
    }

    match files
        .read_regular(
            "sub/a.txt",
            &ExecHostReadRegularOptions::with_cwd(dir.path()).with_stream_min_size(5),
        )
        .unwrap()
    {
        RegularReadResult::Stream { info, .. } => {
            assert_eq!(info.entry_type, FsEntryType::File);
            assert_eq!(info.size, Some(5));
        }
        other => panic!("expected Stream variant, got {other:?}"),
    }

    let big_regular_err = files
        .read_regular("big", &ExecHostReadRegularOptions::with_cwd(dir.path()))
        .unwrap_err();
    assert_eq!(big_regular_err.code(), Some("FS_TOO_LARGE"));

    // read_text error cases.
    fs::write(dir.join("bin"), [65u8, 0, 66]).unwrap();
    fs::write(dir.join("bad"), [0xffu8, 0xfe]).unwrap();
    assert_eq!(
        files.read_text(&missing_target, None).unwrap_err().code,
        FsErrorCode::NotFound
    );
    assert_eq!(
        files.read_text(&dir_target, None).unwrap_err().code,
        FsErrorCode::NotRegularFile
    );
    let bin_target = files
        .resolve("bin", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files.read_text(&bin_target, None).unwrap_err().code,
        FsErrorCode::NotText
    );
    let bad_target = files
        .resolve("bad", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files.read_text(&bad_target, None).unwrap_err().code,
        FsErrorCode::NotText
    );
    let big_target = files
        .resolve("big", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files.read_text(&big_target, None).unwrap_err().code,
        FsErrorCode::TooLarge
    );

    // read_bytes & read_byte_range bounded semantics.
    fs::write(dir.join("img"), [0u8, 1, 2, 255]).unwrap();
    fs::write(dir.join("bigbin"), vec![0u8; TEST_MAX_MESSAGE_BYTES]).unwrap();
    let img_target = files
        .resolve("img", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let bigbin_target = files
        .resolve("bigbin", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files.read_bytes(&img_target, 4, None).unwrap(),
        vec![0, 1, 2, 255]
    );
    let small_cap = files.read_bytes(&img_target, 3, None).unwrap_err();
    assert_eq!(small_cap.code, FsErrorCode::TooLarge);
    assert!(small_cap.message.contains("4 bytes exceeds the 3-byte limit"));
    // Even if caller passes 10x max_message_bytes, read_bytes caps at 2*capacity -> FS_TOO_LARGE.
    assert_eq!(
        files
            .read_bytes(&bigbin_target, 10 * TEST_MAX_MESSAGE_BYTES, None)
            .unwrap_err()
            .code,
        FsErrorCode::TooLarge
    );
    assert_eq!(
        files.read_bytes(&dir_target, 4, None).unwrap_err().code,
        FsErrorCode::NotRegularFile
    );
    assert_eq!(
        files.read_bytes(&missing_target, 4, None).unwrap_err().code,
        FsErrorCode::NotFound
    );

    fs::write(dir.join("ramp"), [0u8, 1, 2, 3, 4, 5]).unwrap();
    let ramp_target = files
        .resolve("ramp", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files
            .read_byte_range(&ramp_target, FsByteRange { offset: 2, length: 3 }, None)
            .unwrap(),
        vec![2, 3, 4]
    );
    assert_eq!(
        files
            .read_byte_range(&bigbin_target, FsByteRange { offset: 0, length: 4 }, None)
            .unwrap(),
        vec![0, 0, 0, 0]
    );
    assert_eq!(
        files
            .read_byte_range(
                &bigbin_target,
                FsByteRange {
                    offset: 0,
                    length: TEST_MAX_MESSAGE_BYTES
                },
                None
            )
            .unwrap_err()
            .code,
        FsErrorCode::TooLarge
    );

    // Wide list_dir exceeding connection limit fails FS_TOO_LARGE while local succeeds
    // (exec-host.spec.ts:575-597).
    let wide_dir = TempDirGuard::new("wide-list");
    for suffix in ["a", "b", "c"] {
        fs::write(wide_dir.join(&format!("{}.{suffix}", "n".repeat(120))), "x").unwrap();
    }
    let local = LocalFileSystem::new(LocalFileSystemConfig::new(wide_dir.path())).unwrap();
    let local_wide_target = local
        .resolve(".", &FsResolveOptions::with_cwd(wide_dir.path()))
        .unwrap();
    assert_eq!(local.list_dir(&local_wide_target, None).unwrap().len(), 3);

    let tight_exec = local_exec_fs(wide_dir.path(), 4096 + 2 * 400, "tight-host");
    let tight_target = tight_exec
        .resolve(".", &FsResolveOptions::with_cwd(wide_dir.path()))
        .unwrap();
    let list_err = tight_exec.list_dir(&tight_target, None).unwrap_err();
    assert_eq!(list_err.code, FsErrorCode::TooLarge);
    assert_eq!(
        list_err.message,
        format!(
            "cannot list \"{}\": larger than the execution host connection carries",
            tight_target.display_path
        )
    );
}

#[test]
fn edit_cases_and_change_cases_match_local_provider() {
    // Parity table adapted verbatim from upstream/dsh/packages/fs/fs-exec-host/tests/edit-cases.spec.ts.
    enum ExpectedEdit {
        Ok { before: &'static str, after: &'static str },
        Err { code: FsErrorCode, msg: fn(&str) -> String },
    }
    struct EditCase {
        name: &'static str,
        content: Vec<u8>,
        old: &'static str,
        new: &'static str,
        replace_all: bool,
        stale: bool,
        expected: ExpectedEdit,
        stored: Vec<u8>,
    }

    let cases = vec![
        EditCase {
            name: "unique match",
            content: b"one two".to_vec(),
            old: "two",
            new: "2",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Ok {
                before: "one two",
                after: "one 2",
            },
            stored: b"one 2".to_vec(),
        },
        EditCase {
            name: "ambiguous match",
            content: b"a a a".to_vec(),
            old: "a",
            new: "b",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::AmbiguousEdit,
                msg: |p| format!("old_string matched 3 times in \"{p}\"; provide a more specific old_string or set replace_all to true"),
            },
            stored: b"a a a".to_vec(),
        },
        EditCase {
            name: "replace all",
            content: b"a a a".to_vec(),
            old: "a",
            new: "b",
            replace_all: true,
            stale: false,
            expected: ExpectedEdit::Ok {
                before: "a a a",
                after: "b b b",
            },
            stored: b"b b b".to_vec(),
        },
        EditCase {
            name: "no match",
            content: b"one".to_vec(),
            old: "two",
            new: "2",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::EditNotFound,
                msg: |p| format!("old_string was not found in \"{p}\""),
            },
            stored: b"one".to_vec(),
        },
        EditCase {
            name: "empty old_string",
            content: b"one".to_vec(),
            old: "",
            new: "2",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::EditNotFound,
                msg: |_| "old_string must be a non-empty string".to_owned(),
            },
            stored: b"one".to_vec(),
        },
        EditCase {
            name: "CRLF file with LF strings",
            content: b"one\r\ntwo\r\nthree\r\n".to_vec(),
            old: "one\ntwo",
            new: "uno\ndos",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Ok {
                before: "one\ntwo\nthree\n",
                after: "uno\ndos\nthree\n",
            },
            stored: b"uno\r\ndos\r\nthree\r\n".to_vec(),
        },
        EditCase {
            name: "binary file",
            content: vec![0x61, 0x00, 0x62],
            old: "a",
            new: "b",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::NotText,
                msg: |p| format!("cannot edit \"{p}\": binary file"),
            },
            stored: vec![0x61, 0x00, 0x62],
        },
        EditCase {
            name: "invalid UTF-8",
            content: vec![0x61, 0xff, 0x62],
            old: "a",
            new: "b",
            replace_all: false,
            stale: false,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::NotText,
                msg: |p| format!("cannot edit \"{p}\": invalid UTF-8 text"),
            },
            stored: vec![0x61, 0xff, 0x62],
        },
        EditCase {
            name: "stale version",
            content: b"one".to_vec(),
            old: "one",
            new: "1",
            replace_all: false,
            stale: true,
            expected: ExpectedEdit::Err {
                code: FsErrorCode::StaleVersion,
                msg: |p| format!("cannot edit \"{p}\": file changed since it was read"),
            },
            stored: b"one".to_vec(),
        },
    ];

    for case in &cases {
        for mode in ["local", "exec-host"] {
            let dir = TempDirGuard::new("edit-case");
            let file_path = dir.join("file.txt");
            let path_str = file_path.to_string_lossy().into_owned();
            fs::write(&file_path, &case.content).unwrap();

            let fs_impl: Box<dyn FileSystem> = if mode == "local" {
                Box::new(LocalFileSystem::new(LocalFileSystemConfig::new(dir.path())).unwrap())
            } else {
                Box::new(local_exec_fs(dir.path(), 1024 * 1024, "build-host"))
            };

            let target = fs_impl
                .resolve(&path_str, &FsResolveOptions::default())
                .unwrap();
            let mut version = fs_impl.stat(&target, None).unwrap().unwrap().version;
            if case.stale {
                // Modify file so prior stat version is genuinely stale (FsVersion is opaque).
                fs::write(&file_path, b"one-changed").unwrap();
                let stale_ver = version;
                fs::write(&file_path, &case.content).unwrap();
                // Ensure mtime/size/ino differs; if same size/ns, write different size then restore?
                // Instead capture version from a distinct file so dev:ino strictly differs!
                let other = dir.join("other.txt");
                fs::write(&other, b"other").unwrap();
                let other_target = fs_impl
                    .resolve(&other.to_string_lossy(), &FsResolveOptions::default())
                    .unwrap();
                version = fs_impl.stat(&other_target, None).unwrap().unwrap().version;
                let _ = stale_ver;
                fs::remove_file(&other).unwrap();
            }

            let req = FsEditRequest {
                old_string: case.old.to_owned(),
                new_string: case.new.to_owned(),
                replace_all: case.replace_all,
            };
            let res = fs_impl.edit_text(&target, &req, Some(&version), None);
            match &case.expected {
                ExpectedEdit::Ok { before, after } => {
                    let outcome = res.unwrap_or_else(|e| {
                        panic!("[{mode}] case '{}' failed unexpectedly: {e}", case.name)
                    });
                    assert_eq!(outcome.before, *before, "[{mode}] {}", case.name);
                    assert_eq!(outcome.after, *after, "[{mode}] {}", case.name);
                }
                ExpectedEdit::Err { code, msg } => {
                    let err = res.unwrap_err();
                    assert_eq!(err.code, *code, "[{mode}] {}", case.name);
                    assert_eq!(err.message, msg(&path_str), "[{mode}] {}", case.name);
                }
            }
            assert_eq!(
                fs::read(&file_path).unwrap(),
                case.stored,
                "[{mode}] stored bytes for {}",
                case.name
            );
        }
    }

    // Patch and move change cases parity (edit-cases.spec.ts:124-210).
    enum ExpectedChange {
        Ok {
            before: Option<&'static str>,
            after: &'static str,
        },
        Err {
            code: FsErrorCode,
            msg: fn(&str) -> String,
        },
    }
    struct ChangeCase {
        name: &'static str,
        content: &'static str,
        hunk_body: &'static str,
        moved: Option<&'static str>,
        stale: bool,
        expected: ExpectedChange,
        stored: Vec<(&'static str, &'static str)>,
    }

    let change_cases = vec![
        ChangeCase {
            name: "patch a CRLF file",
            content: "one\r\ntwo\r\n",
            hunk_body: "@@\n-one\n+uno",
            moved: None,
            stale: false,
            expected: ExpectedChange::Ok {
                before: Some("one\ntwo\n"),
                after: "uno\ntwo\n",
            },
            stored: vec![("file.txt", "uno\r\ntwo\r\n")],
        },
        ChangeCase {
            name: "patch with an unmatched hunk",
            content: "one\n",
            hunk_body: "@@\n-zero\n+uno",
            moved: None,
            stale: false,
            expected: ExpectedChange::Err {
                code: FsErrorCode::PatchMismatch,
                msg: |p| format!("cannot patch \"{p}\": hunk at patch line 3 (oldLines) does not match"),
            },
            stored: vec![("file.txt", "one\n")],
        },
        ChangeCase {
            name: "patch a stale file",
            content: "one\n",
            hunk_body: "@@\n-one\n+uno",
            moved: None,
            stale: true,
            expected: ExpectedChange::Err {
                code: FsErrorCode::StaleVersion,
                msg: |p| format!("cannot patch \"{p}\": file changed since it was read"),
            },
            stored: vec![("file.txt", "one\n")],
        },
        ChangeCase {
            name: "move a CRLF file with hunks",
            content: "one\r\ntwo\r\n",
            hunk_body: "@@\n-two\n+dos",
            moved: Some("moved.txt"),
            stale: false,
            expected: ExpectedChange::Ok {
                before: None,
                after: "one\ndos\n",
            },
            stored: vec![("moved.txt", "one\r\ndos\r\n")],
        },
    ];

    for case in &change_cases {
        for mode in ["local", "exec-host"] {
            let dir = TempDirGuard::new("change-case");
            let file_path = dir.join("file.txt");
            let path_str = file_path.to_string_lossy().into_owned();
            fs::write(&file_path, case.content).unwrap();

            let fs_impl: Box<dyn FileSystem> = if mode == "local" {
                Box::new(LocalFileSystem::new(LocalFileSystemConfig::new(dir.path())).unwrap())
            } else {
                Box::new(local_exec_fs(dir.path(), 1024 * 1024, "build-host"))
            };

            let target = fs_impl
                .resolve(&path_str, &FsResolveOptions::default())
                .unwrap();
            let version = if case.stale {
                let other = dir.join("stale-donor.txt");
                fs::write(&other, "donor").unwrap();
                let donor = fs_impl
                    .resolve(&other.to_string_lossy(), &FsResolveOptions::default())
                    .unwrap();
                let v = fs_impl.stat(&donor, None).unwrap().unwrap().version;
                fs::remove_file(&other).unwrap();
                v
            } else {
                fs_impl.stat(&target, None).unwrap().unwrap().version
            };

            let parsed = hunks(case.hunk_body);
            if let Some(moved_name) = case.moved {
                let dst = fs_impl
                    .resolve(
                        &dir.join(moved_name).to_string_lossy(),
                        &FsResolveOptions::default(),
                    )
                    .unwrap();
                let outcome = fs_impl
                    .move_file(
                        &target,
                        &dst,
                        &FsMoveOptions {
                            hunks: Some(parsed),
                            expected_source: Some(version),
                            expected_destination: None,
                        },
                        None,
                    )
                    .unwrap();
                assert!(outcome.source_deleted());
                if let ExpectedChange::Ok { before, after } = &case.expected {
                    assert_eq!(outcome.destination.before.as_deref(), *before);
                    assert_eq!(outcome.destination.after, *after);
                }
            } else {
                let res = fs_impl.patch_text(&target, &parsed, Some(&version), None);
                match &case.expected {
                    ExpectedChange::Ok { before, after } => {
                        let outcome = res.unwrap();
                        assert_eq!(Some(outcome.before.as_str()), *before);
                        assert_eq!(outcome.after, *after);
                    }
                    ExpectedChange::Err { code, msg } => {
                        let err = res.unwrap_err();
                        assert_eq!(err.code, *code, "[{mode}] {}", case.name);
                        assert_eq!(err.message, msg(&path_str), "[{mode}] {}", case.name);
                    }
                }
            }

            let mut present: Vec<String> = fs::read_dir(dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            present.sort();
            let mut expected_names: Vec<String> =
                case.stored.iter().map(|(n, _)| (*n).to_owned()).collect();
            expected_names.sort();
            assert_eq!(present, expected_names, "[{mode}] {}", case.name);
            for (name, expected_text) in &case.stored {
                assert_eq!(
                    fs::read_to_string(dir.join(name)).unwrap(),
                    *expected_text,
                    "[{mode}] {} file {name}",
                    case.name
                );
            }
        }
    }
}

#[test]
fn write_delete_move_and_patch_race_lifecycle() {
    let dir = TempDirGuard::new("mutations");
    let files = local_exec_fs(dir.path(), TEST_MAX_MESSAGE_BYTES, "build-host");

    // write_text create + mode preservation + replaceIfVersion + write intents.
    let target = files
        .resolve("sub/dir/a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let created = files
        .write_text(&target, "one\r\n", Some(&FsWriteIntent::CreateIfAbsent), None)
        .unwrap();
    assert_eq!(created.operation, FsWriteOperation::Create);
    assert_eq!(created.before, None);
    assert_eq!(created.after, "one\n");
    assert_eq!(fs::read_to_string(dir.join("sub/dir/a.txt")).unwrap(), "one\r\n");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("sub/dir/a.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::set_permissions(dir.join("sub/dir/a.txt"), fs::Permissions::from_mode(0o640)).unwrap();
    }

    let ver = files.stat(&target, None).unwrap().unwrap().version;
    let replaced = files
        .write_text(
            &target,
            "two",
            Some(&FsWriteIntent::ReplaceIfVersion { version: ver }),
            None,
        )
        .unwrap();
    assert_eq!(replaced.operation, FsWriteOperation::Update);
    assert_eq!(replaced.before.as_deref(), Some("one\n"));
    assert_eq!(replaced.after, "two");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.join("sub/dir/a.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
    }

    // CreateIfAbsent on existing fails FS_NOT_OBSERVED.
    assert_eq!(
        files
            .write_text(&target, "x", Some(&FsWriteIntent::CreateIfAbsent), None)
            .unwrap_err()
            .code,
        FsErrorCode::NotObserved
    );

    // write_bytes verbatim.
    let bytes_out = files
        .write_bytes(&target, &[0u8, 1, 2, 3], None, None)
        .unwrap();
    assert_eq!(bytes_out.operation, FsWriteOperation::Update);
    assert_eq!(fs::read(dir.join("sub/dir/a.txt")).unwrap(), vec![0, 1, 2, 3]);

    // Overwriting binary file omits diff basis.
    let after_bin = files.write_text(&target, "text", None, None).unwrap();
    assert_eq!(after_bin.before, None);

    // delete_file returns text basis, and None for binary.
    let del_ver = files.stat(&target, None).unwrap().unwrap().version;
    let deleted = files.delete_file(&target, Some(&del_ver), None).unwrap();
    assert_eq!(deleted.before.as_deref(), Some("text"));
    assert!(!dir.join("sub/dir/a.txt").exists());

    fs::write(dir.join("bin.dat"), [0u8, 1, 2]).unwrap();
    let bin_target = files
        .resolve("bin.dat", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(files.delete_file(&bin_target, None, None).unwrap().before, None);

    // move_file: same target refused, update existing destination without hunks.
    fs::write(dir.join("src.txt"), "new").unwrap();
    fs::write(dir.join("dst.txt"), "old").unwrap();
    let src = files
        .resolve("src.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let dst = files
        .resolve("dst.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    assert_eq!(
        files
            .move_file(&src, &src, &FsMoveOptions::default(), None)
            .unwrap_err()
            .code,
        FsErrorCode::SameTarget
    );
    let dst_ver = files.stat(&dst, None).unwrap().unwrap().version;
    let moved = files
        .move_file(
            &src,
            &dst,
            &FsMoveOptions {
                hunks: None,
                expected_source: None,
                expected_destination: Some(FsWriteIntent::ReplaceIfVersion { version: dst_ver }),
            },
            None,
        )
        .unwrap();
    assert!(moved.source_deleted());
    assert_eq!(moved.destination.operation, FsWriteOperation::Update);
    assert_eq!(moved.destination.before.as_deref(), Some("old"));
    assert_eq!(moved.destination.after, "new");
    assert!(!dir.join("src.txt").exists());
    assert_eq!(fs::read_to_string(dir.join("dst.txt")).unwrap(), "new");

    // Patch race between `load` and `store` fails FS_STALE_VERSION leaving concurrent write
    // intact (exec-host.spec.ts:601-608).
    let race_dir = TempDirGuard::new("patch-race");
    let race_file = race_dir.join("a.txt");
    fs::write(&race_file, "one\n").unwrap();
    let race_file_clone = race_file.clone();
    let spy = Arc::new(SpyRunner::new(
        race_dir.path(),
        ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        Arc::new(Mutex::new(Vec::new())),
        Some(Box::new(move |req| {
            if req.op() == FileOperationOp::Store {
                fs::write(&race_file_clone, "other-longer-content\n").unwrap();
            }
            Ok(())
        })),
    ));
    let race_files = ExecHostFiles::new(spy).files(ExecHostHandle::new("race-host").unwrap());
    let race_target = race_files
        .resolve("a.txt", &FsResolveOptions::with_cwd(race_dir.path()))
        .unwrap();
    let race_err = race_files
        .patch_text(&race_target, &hunks("@@\n-one\n+uno"), None, None)
        .unwrap_err();
    assert_eq!(race_err.code, FsErrorCode::StaleVersion);
    assert_eq!(
        fs::read_to_string(&race_file).unwrap(),
        "other-longer-content\n"
    );

    // Oversized patch result rejected with FS_TOO_LARGE before store.
    let small_files = local_exec_fs(race_dir.path(), 4096 + 2 * 32, "small-host");
    fs::write(race_dir.join("grow.txt"), "one\n").unwrap();
    let grow_target = small_files
        .resolve("grow.txt", &FsResolveOptions::with_cwd(race_dir.path()))
        .unwrap();
    let grow_err = small_files
        .patch_text(
            &grow_target,
            &hunks(&format!("@@\n-one\n+{}", "y".repeat(40))),
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(grow_err.code, FsErrorCode::TooLarge);
    assert_eq!(fs::read_to_string(race_dir.join("grow.txt")).unwrap(), "one\n");
}

#[test]
fn sandbox_policy_carried_per_mutation_and_omitted_on_reads() {
    let dir = TempDirGuard::new("sandbox-policy");
    let runs = Arc::new(Mutex::new(Vec::new()));
    let spy = Arc::new(SpyRunner::new(
        dir.path(),
        ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        Arc::clone(&runs),
        None,
    ));
    let files = ExecHostFiles::new(spy).files(ExecHostHandle::new("build-host").unwrap());
    fs::write(dir.join("a.txt"), "one\n").unwrap();

    // Reads carry no sandbox policy (exec-host.spec.ts:368-380).
    let a = files
        .resolve("a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let b = files
        .resolve("b.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let _ = files.stat(&a, None).unwrap();
    let _ = files
        .lstat("a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let _ = files.read_text(&a, None).unwrap();
    let _ = files.stream_text(&a, None).unwrap().next().unwrap().unwrap();
    let _ = files.read_bytes(&a, 16, None).unwrap();
    let _ = files
        .read_byte_range(&a, FsByteRange { offset: 0, length: 2 }, None)
        .unwrap();
    let root = files
        .resolve(".", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let _ = files.list_dir(&root, None).unwrap();
    let _ = files
        .read_regular("a.txt", &ExecHostReadRegularOptions::with_cwd(dir.path()))
        .unwrap();

    let expected_read_ops = vec![
        FileOperationOp::Resolve,
        FileOperationOp::Resolve,
        FileOperationOp::Stat,
        FileOperationOp::Lstat,
        FileOperationOp::Read,
        FileOperationOp::ByteRange,
        FileOperationOp::Bytes,
        FileOperationOp::ByteRange,
        FileOperationOp::Resolve,
        FileOperationOp::List,
        FileOperationOp::ReadRegular,
    ];
    let recorded_reads: Vec<RecordedRun> = runs.lock().unwrap().drain(..).collect();
    assert_eq!(
        recorded_reads,
        expected_read_ops
            .into_iter()
            .map(|op| RecordedRun { op, sandbox: None })
            .collect::<Vec<_>>()
    );

    // Every run of every mutation carries that mutation's policy (exec-host.spec.ts:382-395).
    let ws_policy = SandboxExecutionPolicy {
        mode: "workspace-write".to_owned(),
    };
    let ro_policy = SandboxExecutionPolicy {
        mode: "read-only".to_owned(),
    };
    let _ = files
        .write_text_with_policy(&b, "two\n", None, None, Some(&ws_policy))
        .unwrap();
    let _ = files
        .write_bytes_with_policy(&b, b"two\n", None, None, Some(&ws_policy))
        .unwrap();
    let _ = files
        .edit_text_with_policy(
            &a,
            &FsEditRequest {
                old_string: "one".to_owned(),
                new_string: "uno".to_owned(),
                replace_all: false,
            },
            None,
            None,
            Some(&ws_policy),
        )
        .unwrap();
    let _ = files
        .patch_text_with_policy(&a, &hunks("@@\n-uno\n+eins"), None, None, Some(&ro_policy))
        .unwrap();
    let _ = files
        .delete_file_with_policy(&b, None, None, Some(&ws_policy))
        .unwrap();
    let _ = files
        .move_file_with_policy(&a, &b, &FsMoveOptions::default(), None, Some(&ws_policy))
        .unwrap();
    // Omitted policy (standard FileSystem trait call) carries None.
    let _ = files.write_text(&b, "unconfined\n", None, None).unwrap();

    let recorded_mutations: Vec<RecordedRun> = runs.lock().unwrap().drain(..).collect();
    assert_eq!(
        recorded_mutations,
        vec![
            RecordedRun {
                op: FileOperationOp::Write,
                sandbox: Some(ws_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Write,
                sandbox: Some(ws_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Edit,
                sandbox: Some(ws_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Load,
                sandbox: Some(ro_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Store,
                sandbox: Some(ro_policy)
            },
            RecordedRun {
                op: FileOperationOp::Delete,
                sandbox: Some(ws_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Load,
                sandbox: Some(ws_policy.clone())
            },
            RecordedRun {
                op: FileOperationOp::Move,
                sandbox: Some(ws_policy)
            },
            RecordedRun {
                op: FileOperationOp::Write,
                sandbox: None
            },
        ]
    );
    assert_eq!(fs::read_to_string(dir.join("b.txt")).unwrap(), "unconfined\n");

    // Simulated daemon-side SANDBOX_DENIED maps to FS_SANDBOX_DENIED without touching disk.
    let deny_dir = TempDirGuard::new("sandbox-denied");
    let deny_msg = "cannot write \"/srv/a.txt\": sandbox mode \"read-only\" allows reads only";
    let deny_spy = Arc::new(SpyRunner::new(
        deny_dir.path(),
        ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        Arc::new(Mutex::new(Vec::new())),
        Some(Box::new(move |req| {
            if req.op() == FileOperationOp::Write {
                return Err(ExecHostRunError::sandbox_denied(deny_msg));
            }
            Ok(())
        })),
    ));
    let deny_files = ExecHostFiles::new(deny_spy).files(ExecHostHandle::new("deny-host").unwrap());
    let target = deny_files
        .resolve("a.txt", &FsResolveOptions::with_cwd(deny_dir.path()))
        .unwrap();
    let err = deny_files
        .write_text_with_policy(
            &target,
            "a",
            None,
            None,
            Some(&SandboxExecutionPolicy {
                mode: "read-only".to_owned(),
            }),
        )
        .unwrap_err();
    let fs_err = err.as_fs_error().expect("mapped to FsError");
    assert_eq!(fs_err.code, FsErrorCode::SandboxDenied);
    assert_eq!(fs_err.message, deny_msg);
    assert_eq!(fs::read_dir(deny_dir.path()).unwrap().count(), 0);
}

#[test]
fn run_error_mapping_unavailable_codes_capacity_mismatch_and_abort() {
    // 1. Subject table for all 15 FileOperationRequest variants (index.ts:76-93).
    let subject_cases: Vec<(FileOperationRequest, &str, &str)> = vec![
        (
            FileOperationRequest::Resolve {
                path: "/p/res".to_owned(),
                cwd: None,
            },
            "resolve",
            "/p/res",
        ),
        (
            FileOperationRequest::Stat {
                path: "/p/stat".to_owned(),
            },
            "stat",
            "/p/stat",
        ),
        (
            FileOperationRequest::Lstat {
                path: "/p/lstat".to_owned(),
                cwd: None,
            },
            "lstat",
            "/p/lstat",
        ),
        (
            FileOperationRequest::List {
                path: "/r/list".to_owned(),
                display: "/d/list".to_owned(),
            },
            "list",
            "/d/list",
        ),
        (
            FileOperationRequest::ReadRegular {
                path: "/p/reg".to_owned(),
                cwd: None,
                stream_min_size: None,
            },
            "read",
            "/p/reg",
        ),
        (
            FileOperationRequest::Read {
                path: "/r/read".to_owned(),
                display: "/d/read".to_owned(),
            },
            "read",
            "/d/read",
        ),
        (
            FileOperationRequest::Text {
                bytes: vec![],
                tail: vec![],
                offset: 0,
                final_chunk: true,
                display: "/d/text".to_owned(),
            },
            "read",
            "/d/text",
        ),
        (
            FileOperationRequest::Bytes {
                path: "/r/bytes".to_owned(),
                display: "/d/bytes".to_owned(),
                max_bytes: 8,
            },
            "read",
            "/d/bytes",
        ),
        (
            FileOperationRequest::ByteRange {
                path: "/r/range".to_owned(),
                display: "/d/range".to_owned(),
                offset: 0,
                length: 8,
            },
            "read",
            "/d/range",
        ),
        (
            FileOperationRequest::Write {
                path: "/r/w".to_owned(),
                display: "/d/w".to_owned(),
                content: FileOperationWriteContent::Text("x".to_owned()),
                expected: None,
                basis_max_bytes: 16,
            },
            "write",
            "/d/w",
        ),
        (
            FileOperationRequest::Edit {
                path: "/r/e".to_owned(),
                display: "/d/e".to_owned(),
                edit: FsEditRequest {
                    old_string: "a".to_owned(),
                    new_string: "b".to_owned(),
                    replace_all: false,
                },
                expected: None,
            },
            "edit",
            "/d/e",
        ),
        (
            FileOperationRequest::Load {
                path: "/r/l".to_owned(),
                display: "/d/l".to_owned(),
                verb: "patch".to_owned(),
                expected: None,
                destination: Some(FileOperationLoadDestination {
                    path: "/r/dest".to_owned(),
                    display: "/d/dest".to_owned(),
                    expected: None,
                }),
            },
            "patch",
            "/d/l",
        ),
        (
            FileOperationRequest::Store {
                path: "/r/s".to_owned(),
                display: "/d/s".to_owned(),
                verb: "patch".to_owned(),
                content: "x".to_owned(),
                crlf: false,
                version: "v1".to_owned(),
            },
            "patch",
            "/d/s",
        ),
        (
            FileOperationRequest::Delete {
                path: "/r/del".to_owned(),
                display: "/d/del".to_owned(),
                expected: None,
                basis_max_bytes: 16,
            },
            "delete",
            "/d/del",
        ),
        (
            FileOperationRequest::Move {
                source: "/r/src".to_owned(),
                source_display: "/d/src".to_owned(),
                source_version: "v1".to_owned(),
                destination: "/r/dst".to_owned(),
                destination_display: "/d/dst".to_owned(),
                content: "x".to_owned(),
                crlf: false,
                expected: None,
                basis_max_bytes: 16,
            },
            "move",
            "/d/src",
        ),
    ];
    for (req, verb, display) in &subject_cases {
        assert_eq!(request_subject(req), (*verb, *display));
        assert_eq!(req.subject(), (*verb, *display));
    }

    // 2. Full map_run_error matrix (index.ts:99-112).
    let resolve_req = FileOperationRequest::Resolve {
        path: "/x".to_owned(),
        cwd: None,
    };

    // Aborted takes precedence over SANDBOX_UNAVAILABLE and uncoded defects.
    let abort_over_sandbox = map_run_error(
        &ExecHostRunError::sandbox_unavailable("no sandbox"),
        &resolve_req,
        true,
    );
    assert_eq!(abort_over_sandbox.as_fs_error().unwrap().code, FsErrorCode::Aborted);
    assert_eq!(abort_over_sandbox.message(), "resolve aborted");

    let abort_over_uncoded = map_run_error(&ExecHostRunError::uncoded("defect"), &resolve_req, true);
    assert_eq!(abort_over_uncoded.as_fs_error().unwrap().code, FsErrorCode::Aborted);

    // Uncoded failure is NOT swallowed into FsError.
    let uncoded = map_run_error(&ExecHostRunError::uncoded("type defect"), &resolve_req, false);
    assert!(uncoded.is_uncoded());
    assert!(uncoded.as_fs_error().is_none());
    assert_eq!(uncoded.code(), None);
    assert_eq!(uncoded.message(), "type defect");

    // SANDBOX_UNAVAILABLE keeps its exact code.
    let sandbox_unavail = map_run_error(
        &ExecHostRunError::sandbox_unavailable("cannot confine"),
        &resolve_req,
        false,
    );
    assert!(sandbox_unavail.is_sandbox_unavailable());
    assert!(sandbox_unavail.as_fs_error().is_none());
    assert_eq!(sandbox_unavail.code(), Some(SANDBOX_UNAVAILABLE));
    assert_eq!(sandbox_unavail.message(), "cannot confine");

    // Remote SANDBOX_DENIED -> FS_SANDBOX_DENIED keeping remote message.
    assert_eq!(SANDBOX_DENIED, "SANDBOX_DENIED");
    let denied = map_run_error(
        &ExecHostRunError::sandbox_denied("blocked by guard"),
        &resolve_req,
        false,
    );
    assert_eq!(denied.as_fs_error().unwrap().code, FsErrorCode::SandboxDenied);
    assert_eq!(denied.message(), "blocked by guard");
    assert_eq!(
        sandbox_unavail.to_harness_error().code,
        harness_types::ErrorCode::CapabilityDenied
    );
    assert_eq!(
        uncoded.to_harness_error().code,
        harness_types::ErrorCode::EffectFailed
    );

    // Every one of the 16 FS_ERROR_CODES passes through verbatim from remote failure.
    for code_str in FS_ERROR_CODES {
        let remote_err = ExecHostRunError::run_failed(
            "outer msg",
            ExecHostRemoteFailure {
                name: "FsError".to_owned(),
                message: format!("remote {code_str}"),
                code: Some(code_str.to_owned()),
            },
        );
        let mapped = map_run_error(&remote_err, &resolve_req, false);
        let fs_err = mapped.as_fs_error().expect("known FS code maps to FsError");
        assert_eq!(fs_err.code.as_str(), code_str);
        assert_eq!(fs_err.message, format!("remote {code_str}"));
    }

    // Remote unknown code (EBUSY) or missing code -> FS_IO_ERROR with cannot <verb> "<display>": <msg>.
    let ebusy = map_run_error(
        &ExecHostRunError::run_failed(
            "busy",
            ExecHostRemoteFailure {
                name: "Error".to_owned(),
                message: "busy".to_owned(),
                code: Some("EBUSY".to_owned()),
            },
        ),
        &resolve_req,
        false,
    );
    assert_eq!(ebusy.as_fs_error().unwrap().code, FsErrorCode::IoError);
    assert_eq!(ebusy.message(), "cannot resolve \"/x\": busy");

    let no_remote_code = map_run_error(
        &ExecHostRunError::run_failed(
            "crash",
            ExecHostRemoteFailure {
                name: "Error".to_owned(),
                message: "crash".to_owned(),
                code: None,
            },
        ),
        &resolve_req,
        false,
    );
    assert_eq!(
        no_remote_code.as_fs_error().unwrap().code,
        FsErrorCode::IoError
    );
    assert_eq!(no_remote_code.message(), "cannot resolve \"/x\": crash");

    // 3. unavailable_message across all 6 UNAVAILABLE_CODES + single-level FsError cause wrap
    // (exec-host.spec.ts:746-766).
    assert_eq!(UNAVAILABLE_CODES.len(), 6);
    for code in UNAVAILABLE_CODES {
        assert!(is_unavailable_code(code));
        let direct = ExecHostRunError::coded(code, format!("{code} detail"));
        assert_eq!(
            ExecHostFiles::unavailable_message(&direct),
            Some(format!("{code} detail").as_str())
        );

        let wrapped = map_run_error(&direct, &resolve_req, false);
        assert_eq!(
            ExecHostFiles::unavailable_message(&wrapped),
            Some(format!("cannot resolve \"/x\": {code} detail").as_str())
        );
        let fs_err = wrapped.as_fs_error().unwrap();
        assert_eq!(
            ExecHostFiles::unavailable_message(fs_err),
            Some(format!("cannot resolve \"/x\": {code} detail").as_str())
        );
    }

    // Non-unavailable errors return None.
    assert_eq!(
        ExecHostFiles::unavailable_message(&ExecHostRunError::coded(
            EXEC_HOST_RUN_FAILED,
            "crash"
        )),
        None
    );
    assert_eq!(
        ExecHostFiles::unavailable_message(&FsError::new(
            FsErrorCode::NotFound,
            "missing",
            "file",
            "absent",
            "test",
            "hint"
        )),
        None
    );
    assert_eq!(ExecHostFiles::unavailable_message(&sandbox_unavail), None);
    assert_eq!(ExecHostFiles::unavailable_message(&uncoded), None);
    assert_eq!(
        ExecHostFiles::unavailable_message(&ExecHostRunError::uncoded("plain")),
        None
    );

    // 4. Capacity math boundary safety (underflow / tiny / huge values never panic).
    assert_eq!(EXEC_HOST_MESSAGE_MARGIN_BYTES, 4096);
    assert_eq!(message_text_capacity(0), 0);
    assert_eq!(message_text_capacity(1), 0);
    assert_eq!(message_text_capacity(4095), 0);
    assert_eq!(message_text_capacity(4096), 0);
    assert_eq!(message_text_capacity(4097), 0);
    assert_eq!(message_text_capacity(4098), 1);
    assert_eq!(message_text_capacity(64 * 1024), 30_720);
    assert!(!fits_message_text(0, 4095));
    assert!(fits_message_text(0, 4096));
    assert!(!fits_message_text(1, 4096));
    assert!(fits_message_text(1, 4098));
    assert_eq!(stream_chunk_length(0), 1);
    assert_eq!(stream_chunk_length(4096), 1);
    assert_eq!(stream_chunk_length(4098), 2);
    assert_eq!(stream_chunk_length(64 * 1024), 61_440);
    assert_eq!(
        stream_chunk_length(usize::MAX),
        EXEC_HOST_STREAM_MAX_CHUNK_BYTES
    );
    assert_eq!(bounded_read_bytes_limit(100, 4096), 0);
    assert_eq!(bounded_read_bytes_limit(100, 64 * 1024), 100);
    assert_eq!(bounded_read_bytes_limit(100_000, 64 * 1024), 61_440);
    assert_eq!(bounded_read_bytes_limit(1024, usize::MAX), 1024);

    // 5. Mismatched op/result variant fails closed with structured FS_IO_ERROR.
    let mismatch_runner = Arc::new(StubRunner {
        limits: ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        calls: Arc::new(AtomicUsize::new(0)),
        handler: Box::new(|_, _, _| {
            Ok(FileOperationResult::Stat(Some(FileOperationInfo {
                version: "v1".to_owned(),
                entry_type: FsPathEntryType::File,
                size: 1,
                mode: 0o600,
            })))
        }),
    });
    let mismatch_fs =
        ExecHostFiles::new(mismatch_runner).files(ExecHostHandle::new("mismatch").unwrap());
    let mismatch_err = mismatch_fs
        .resolve("/x", &FsResolveOptions::default())
        .unwrap_err();
    assert_eq!(mismatch_err.code, FsErrorCode::IoError);
    assert!(mismatch_err.expected.contains("resolve"));
    assert!(mismatch_err.found.contains("stat"));

    // 6. Fake runner returning oversized Read or Bytes fails closed with FS_TOO_LARGE on client.
    let oversized_runner = Arc::new(StubRunner {
        limits: ExecHostLimits::new(4096 + 2 * 10), // capacity = 10, 2*capacity = 20
        calls: Arc::new(AtomicUsize::new(0)),
        handler: Box::new(|_, req, _| match req {
            FileOperationRequest::Resolve { path, .. } => Ok(FileOperationResult::Resolve {
                display: path.clone(),
                real: path.clone(),
            }),
            FileOperationRequest::Read { .. } => Ok(FileOperationResult::Read("x".repeat(11))),
            FileOperationRequest::Bytes { max_bytes, .. } => {
                // Verify client already capped max_bytes to 2*capacity = 20.
                assert_eq!(*max_bytes, 20);
                Ok(FileOperationResult::Bytes(vec![0u8; 21]))
            }
            other => Err(ExecHostRunError::coded(
                "EXEC_HOST_UNREACHABLE",
                format!("unexpected {:?}", other.op()),
            )),
        }),
    });
    let oversized_fs =
        ExecHostFiles::new(oversized_runner).files(ExecHostHandle::new("cap-host").unwrap());
    let cap_target = oversized_fs
        .resolve("/x", &FsResolveOptions::default())
        .unwrap();
    assert_eq!(
        oversized_fs.read_text(&cap_target, None).unwrap_err().code,
        FsErrorCode::TooLarge
    );
    assert_eq!(
        oversized_fs
            .read_bytes(&cap_target, 10_000, None)
            .unwrap_err()
            .code,
        FsErrorCode::TooLarge
    );

    // 7. Lossless ExecHostFsError through run_request preserves SANDBOX_UNAVAILABLE and Uncoded.
    let unavail_runner = Arc::new(StubRunner {
        limits: ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        calls: Arc::new(AtomicUsize::new(0)),
        handler: Box::new(|_, req, _| match req {
            FileOperationRequest::Stat { .. } => {
                Err(ExecHostRunError::sandbox_unavailable("policy unsupported"))
            }
            _ => Err(ExecHostRunError::uncoded("unexpected defect")),
        }),
    });
    let unavail_fs =
        ExecHostFiles::new(unavail_runner).files(ExecHostHandle::new("err-host").unwrap());
    let err1 = unavail_fs
        .run_request(
            &FileOperationRequest::Stat {
                path: "/x".to_owned(),
            },
            None,
            None,
        )
        .unwrap_err();
    assert!(err1.is_sandbox_unavailable());
    assert_eq!(err1.code(), Some(SANDBOX_UNAVAILABLE));

    let err2 = unavail_fs
        .run_request(&resolve_req, None, None)
        .unwrap_err();
    assert!(err2.is_uncoded());
    assert_eq!(err2.code(), None);
    assert_eq!(err2.message(), "unexpected defect");

    // 8. Cancelled operations return FS_ABORTED and never mutate disk (exec-host.spec.ts:635-650).
    let cancel_dir = TempDirGuard::new("cancel");
    fs::write(cancel_dir.join("kept.txt"), "kept").unwrap();
    let cancel_files = local_exec_fs(cancel_dir.path(), TEST_MAX_MESSAGE_BYTES, "cancel-host");
    let kept = cancel_files
        .resolve("kept.txt", &FsResolveOptions::with_cwd(cancel_dir.path()))
        .unwrap();
    let new_file = cancel_files
        .resolve("new.txt", &FsResolveOptions::with_cwd(cancel_dir.path()))
        .unwrap();
    let aborted = Arc::new(AtomicBool::new(true));

    assert_eq!(
        cancel_files
            .resolve(
                "kept.txt",
                &FsResolveOptions::with_cwd(cancel_dir.path()).with_abort(Arc::clone(&aborted))
            )
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        cancel_files
            .read_regular(
                "kept.txt",
                &ExecHostReadRegularOptions::with_cwd(cancel_dir.path())
                    .with_abort(Arc::clone(&aborted))
            )
            .unwrap_err()
            .code(),
        Some("FS_ABORTED")
    );
    assert_eq!(
        cancel_files
            .write_text(&kept, "replaced", None, Some(aborted.as_ref()))
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        cancel_files
            .edit_text(
                &kept,
                &FsEditRequest {
                    old_string: "kept".to_owned(),
                    new_string: "edited".to_owned(),
                    replace_all: false,
                },
                None,
                Some(aborted.as_ref())
            )
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        cancel_files
            .patch_text(&kept, &hunks("@@\n-kept\n+patched"), None, Some(aborted.as_ref()))
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        cancel_files
            .delete_file(&kept, None, Some(aborted.as_ref()))
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(
        cancel_files
            .move_file(&kept, &new_file, &FsMoveOptions::default(), Some(aborted.as_ref()))
            .unwrap_err()
            .code,
        FsErrorCode::Aborted
    );
    assert_eq!(fs::read_to_string(cancel_dir.join("kept.txt")).unwrap(), "kept");
    assert!(!cancel_dir.join("new.txt").exists());
}

#[test]
fn text_op_step_handles_bom_split_utf8_and_late_nul() {
    let dir = TempDirGuard::new("text-step");
    let files = local_exec_fs(dir.path(), TEST_MAX_MESSAGE_BYTES, "text-host");

    // Step 1: leading BOM + first 2 bytes of 4-byte char 𐐷 (F0 90 90 B7).
    let step1 = files
        .run_request(
            &FileOperationRequest::Text {
                bytes: vec![0xEF, 0xBB, 0xBF, b'h', b'i', 0xF0, 0x90],
                tail: vec![],
                offset: 0,
                final_chunk: false,
                display: "/x".to_owned(),
            },
            None,
            None,
        )
        .unwrap();
    let tail1 = match step1 {
        FileOperationResult::Text { text, tail } => {
            assert_eq!(text, "hi");
            assert_eq!(tail, vec![0xF0, 0x90]);
            tail
        }
        other => panic!("unexpected {other:?}"),
    };

    // Step 2: completes 𐐷; later BOM is preserved (not at offset 0).
    let step2 = files
        .run_request(
            &FileOperationRequest::Text {
                bytes: vec![0x90, 0xB7, 0xEF, 0xBB, 0xBF],
                tail: tail1,
                offset: 7,
                final_chunk: true,
                display: "/x".to_owned(),
            },
            None,
            None,
        )
        .unwrap();
    match step2 {
        FileOperationResult::Text { text, tail } => {
            assert_eq!(text, "𐐷\u{FEFF}");
            assert!(tail.is_empty());
        }
        other => panic!("unexpected {other:?}"),
    }

    // NUL byte at offset >= 8192 is allowed; NUL byte at offset < 8192 is rejected.
    let late_ok = files
        .run_request(
            &FileOperationRequest::Text {
                bytes: vec![0, b'a'],
                tail: vec![],
                offset: 8192,
                final_chunk: true,
                display: "/x".to_owned(),
            },
            None,
            None,
        )
        .unwrap();
    assert!(matches!(late_ok, FileOperationResult::Text { text, .. } if text == "\0a"));

    let early_err = files
        .run_request(
            &FileOperationRequest::Text {
                bytes: vec![b'a', 0],
                tail: vec![],
                offset: 8190,
                final_chunk: true,
                display: "/x".to_owned(),
            },
            None,
            None,
        )
        .unwrap_err();
    assert_eq!(early_err.code(), Some("FS_NOT_TEXT"));
}

#[cfg(unix)]
#[test]
fn move_reports_retained_source_failure_when_unlink_fails() {
    use std::os::unix::fs::PermissionsExt;

    // Skip if running as root (chmod 0o500 does not deny unlink for uid 0).
    let is_root = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|u| u.parse::<u32>().ok())
        })
        == Some(0);
    if is_root {
        // Still test retained source via a stub runner returning source_failure!
        let stub = Arc::new(StubRunner {
            limits: ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
            calls: Arc::new(AtomicUsize::new(0)),
            handler: Box::new(|_, req, _| match req {
                FileOperationRequest::Resolve { path, .. } => Ok(FileOperationResult::Resolve {
                    display: path.clone(),
                    real: path.clone(),
                }),
                FileOperationRequest::Load { .. } => Ok(FileOperationResult::Load {
                    content: "a".to_owned(),
                    crlf: false,
                    version: "v1".to_owned(),
                }),
                FileOperationRequest::Move { .. } => Ok(FileOperationResult::Move {
                    operation: FsWriteOperation::Create,
                    version: "v2".to_owned(),
                    before: None,
                    source_failure: Some(harness_fs::FsMoveSourceFailure {
                        code: FsErrorCode::PermissionDenied,
                        message: "cannot delete \"/locked/a.txt\": permission denied".to_owned(),
                    }),
                }),
                other => Err(ExecHostRunError::coded(
                    "EXEC_HOST_UNREACHABLE",
                    format!("unexpected {:?}", other.op()),
                )),
            }),
        });
        let files = ExecHostFiles::new(stub).files(ExecHostHandle::new("root-sim").unwrap());
        let src = files
            .resolve("/locked/a.txt", &FsResolveOptions::default())
            .unwrap();
        let dst = files
            .resolve("/b.txt", &FsResolveOptions::default())
            .unwrap();
        let outcome = files
            .move_file(&src, &dst, &FsMoveOptions::default(), None)
            .unwrap();
        assert!(!outcome.source_deleted());
        let failure = outcome.source_failure().expect("retained source failure");
        assert_eq!(failure.code, FsErrorCode::PermissionDenied);
        assert!(failure.message.contains("cannot delete \"/locked/a.txt\""));
        return;
    }

    let dir = TempDirGuard::new("move-retained");
    let locked = dir.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("a.txt"), "a").unwrap();
    let locked_clone = locked.clone();
    let spy = Arc::new(SpyRunner::new(
        dir.path(),
        ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        Arc::new(Mutex::new(Vec::new())),
        Some(Box::new(move |req| {
            if req.op() == FileOperationOp::Move {
                fs::set_permissions(&locked_clone, fs::Permissions::from_mode(0o500)).unwrap();
            }
            Ok(())
        })),
    ));
    let files = ExecHostFiles::new(spy).files(ExecHostHandle::new("move-host").unwrap());
    let src = files
        .resolve("locked/a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let dst = files
        .resolve("b.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let outcome = files
        .move_file(&src, &dst, &FsMoveOptions::default(), None)
        .unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(!outcome.source_deleted());
    assert_eq!(outcome.source_before.as_deref(), Some("a"));
    assert_eq!(outcome.destination.operation, FsWriteOperation::Create);
    assert_eq!(outcome.destination.after, "a");
    let failure = outcome.source_failure().expect("source failure reported");
    assert_eq!(failure.code, FsErrorCode::PermissionDenied);
    assert!(failure.message.contains("cannot delete"));
    assert_eq!(fs::read_to_string(dir.join("b.txt")).unwrap(), "a");
}

#[test]
fn advisory_a1_local_exec_host_runner_locks_mutations_and_dual_path_moves() {
    use std::sync::Barrier;
    use std::thread;
    use std::time::Duration;

    let dir = TempDirGuard::new("advisory-a1-locks");
    let runner = Arc::new(
        LocalExecHostFileRunner::new(dir.path(), ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES))
            .unwrap(),
    );
    let factory = ExecHostFiles::new(runner);
    let files = factory.files(ExecHostHandle::new("lock-host").unwrap());

    // 1. Concurrent guarded edits on the same file through LocalExecHostFileRunner serialize
    //    under LocalFileSystem's per-path lock: exactly one succeeds per version, others see
    //    FS_STALE_VERSION without corrupting file contents.
    let target = files
        .resolve("shared.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let initial = files.write_text(&target, "v0\n", None, None).unwrap();

    let barrier = Arc::new(Barrier::new(4));
    let mut handles = Vec::new();
    for worker in 0..4 {
        let f = files.clone();
        let t = target.clone();
        let v = initial.version.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            f.edit_text(
                &t,
                &FsEditRequest {
                    old_string: "v0".to_owned(),
                    new_string: format!("v1-{worker}"),
                    replace_all: false,
                },
                Some(&v),
                None,
            )
        }));
    }
    let mut succeeded = 0usize;
    let mut stale = 0usize;
    for h in handles {
        match h.join().unwrap() {
            Ok(_) => succeeded += 1,
            Err(err) => {
                assert_eq!(err.code, FsErrorCode::StaleVersion);
                stale += 1;
            }
        }
    }
    assert_eq!(succeeded, 1);
    assert_eq!(stale, 3);
    let after = fs::read_to_string(dir.join("shared.txt")).unwrap();
    assert!(after.starts_with("v1-") && after.ends_with('\n'));

    // 2. Concurrent opposing-direction moves (a -> b and b -> a) acquire dual-path sorted
    //    locks and complete promptly without deadlock.
    let a = files
        .resolve("a.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let b = files
        .resolve("b.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let files_bg = files.clone();
    let a_bg = a.clone();
    let b_bg = b.clone();
    thread::spawn(move || {
        for round in 0..10 {
            let _ = files_bg.write_text(&a_bg, &format!("a-{round}"), None, None);
            let _ = files_bg.write_text(&b_bg, &format!("b-{round}"), None, None);
            let bar = Arc::new(Barrier::new(2));
            let f1 = files_bg.clone();
            let a1 = a_bg.clone();
            let b1 = b_bg.clone();
            let bar1 = Arc::clone(&bar);
            let t1 = thread::spawn(move || {
                bar1.wait();
                let _ = f1.move_file(&a1, &b1, &FsMoveOptions::default(), None);
            });
            let f2 = files_bg.clone();
            let a2 = a_bg.clone();
            let b2 = b_bg.clone();
            let bar2 = Arc::clone(&bar);
            let t2 = thread::spawn(move || {
                bar2.wait();
                let _ = f2.move_file(&b2, &a2, &FsMoveOptions::default(), None);
            });
            t1.join().unwrap();
            t2.join().unwrap();
        }
        let _ = done_tx.send(());
    });
    done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("opposing dual-path moves must not deadlock");
}

#[test]
fn advisory_a2_read_byte_range_enforces_client_length_bound_fail_closed() {
    let stub = Arc::new(StubRunner {
        limits: ExecHostLimits::new(TEST_MAX_MESSAGE_BYTES),
        calls: Arc::new(AtomicUsize::new(0)),
        handler: Box::new(|_, req, _| match req {
            FileOperationRequest::Resolve { path, .. } => Ok(FileOperationResult::Resolve {
                display: path.clone(),
                real: path.clone(),
            }),
            FileOperationRequest::ByteRange { .. } => {
                // Malicious/buggy remote returns more bytes than requested range.length.
                Ok(FileOperationResult::ByteRange(b"0123456789abcdef".to_vec()))
            }
            other => Err(ExecHostRunError::coded(
                "EXEC_HOST_UNREACHABLE",
                format!("unexpected {:?}", other.op()),
            )),
        }),
    });
    let files = ExecHostFiles::new(stub).files(ExecHostHandle::new("stub-host").unwrap());
    let target = files
        .resolve("/data.bin", &FsResolveOptions::default())
        .unwrap();

    let err = files
        .read_byte_range(
            &target,
            FsByteRange {
                offset: 0,
                length: 4,
            },
            None,
        )
        .unwrap_err();
    assert_eq!(err.code, FsErrorCode::TooLarge);
    assert!(err.message.contains("16 bytes exceeds the 4-byte requested range"));
    assert!(!err.expected.is_empty());
    assert!(!err.found.is_empty());
    assert!(!err.location.is_empty());
    assert!(!err.fix_hint.is_empty());

    // Zero-length range receiving non-empty bytes also fails closed with FS_TOO_LARGE.
    let err_zero = files
        .read_byte_range(
            &target,
            FsByteRange {
                offset: 0,
                length: 0,
            },
            None,
        )
        .unwrap_err();
    assert_eq!(err_zero.code, FsErrorCode::TooLarge);
}

#[test]
fn advisory_a3_lstat_rejects_nul_byte_with_fs_not_found() {
    let dir = TempDirGuard::new("advisory-a3-lstat-nul");
    let local = LocalFileSystem::new(LocalFileSystemConfig::new(dir.path())).unwrap();
    let remote = local_exec_fs(dir.path(), TEST_MAX_MESSAGE_BYTES, "lstat-host");

    let local_err = local
        .lstat("bad\0name.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap_err();
    assert_eq!(local_err.code, FsErrorCode::NotFound);
    assert!(local_err.message.contains("NUL"));
    assert!(!local_err.expected.is_empty());
    assert!(!local_err.found.is_empty());
    assert!(!local_err.location.is_empty());
    assert!(!local_err.fix_hint.is_empty());

    let remote_err = remote
        .lstat("bad\0name.txt", &FsResolveOptions::with_cwd(dir.path()))
        .unwrap_err();
    assert_eq!(remote_err.code, FsErrorCode::NotFound);
    assert!(remote_err.message.contains("NUL"));
}
