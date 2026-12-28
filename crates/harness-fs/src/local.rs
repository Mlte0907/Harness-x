//! Host-filesystem implementation of [`FileSystem`] (`LocalFileSystem`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs-local/src/index.ts:34-220` (`Config`,
//!     `DEFAULT_DIFF_BASIS_MAX_BYTES`, `LocalFileSystem`: `watch` `:59-77`, per-target
//!     ordered locking, `resolve`, `processPath`, `processPathFromHostPath`, `fileUrl`,
//!     `contains`, `stat`, `lstat`, `readText`, `streamText`, `readBytes`, `readByteRange`,
//!     `listDir`, `writeText`, `writeBytes`, `editText`, `deleteFile`, `moveFile`)
//!   - `upstream/dsh/packages/fs/fs-local/src/fsio.ts:29-174` (`stagingDirectoryName`,
//!     `stagingFileName`, `expandHomePrefix`, `readByteWindow`, `streamWholeText`)
//!   - `upstream/dsh/packages/util/file-operations/src/index.ts:227-843,914-995`
//!     (`versionOf`, `probe`, `requireFile`, `writeTarget`, `normalize`, `crlfOf`,
//!     `restore`, `SAMPLE_BYTES=8192`, `decode`, `basis`, `literalEdit`, `publish` with
//!     owner-only staging dir + `hard_link` for `createIfAbsent` + `rename` for replace,
//!     `displayPath`, `resolveTarget` ancestor realpath walk, streaming `text` UTF-8 step)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all host `std::fs` I/O confined here,
//!     never inside `harness-core`, Invariant #3)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `StagingDir` with
//!     consuming `commit_link(self)` / `commit_rename(self)` / `abort(self)`, Invariant #4)
//!   - `upstream/blood-guide/traps.txt` (UTF-8 boundary-safe chunk decoding)
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` implementation; `win32.ts` and `FileOperationHooks` are
//!     omitted (registered in `known_differences`).
//!   - Optional `confined_root` on [`LocalFileSystemConfig`] enables direct containment
//!     enforcement inside `resolve()` (rejecting `..` or symlink escape outside `root`
//!     with `FS_SANDBOX_DENIED`), while default `confined_root: None` preserves bare
//!     upstream `fs-local` behavior where `cwd` is a resolution default and `contains()`
//!     tests canonical containment.

use std::collections::{BTreeSet, HashMap};
use std::env;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use crate::fs_patch::{apply_hunks, ApplyHunksResult, PatchHunk};
use crate::seam::{FileSystem, TextChunkStream};
use crate::types::{
    check_aborted, fs_error_from_io, is_absent_io_error, is_already_exists_io_error,
    is_not_dir_io_error, is_permission_io_error, FsByteRange, FsDeleteOutcome, FsDirEntry,
    FsEditOutcome, FsEditRequest, FsEntryType, FsError, FsErrorCode, FsInfo, FsMoveOptions,
    FsMoveOutcome, FsMoveSourceFailure, FsMoveSourceRemoval, FsPathEntryType, FsPathInfo,
    FsResolveOptions, FsTarget, FsTargetKey, FsVersion, FsWriteBytesOutcome, FsWriteIntent,
    FsWriteOperation, FsWriteOutcome,
};
use crate::watch::{
    start_local_poll_watch, validate_watch_poll_interval_ms, FsWatchCallback, FsWatchHandle,
    DEFAULT_WATCH_POLL_INTERVAL_MS,
};

/// Default exclusive UTF-8 byte cap on each overwrite/delete/move diff basis (10 MiB)
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:44`).
pub const DEFAULT_DIFF_BASIS_MAX_BYTES: usize = 10 * 1024 * 1024;

/// Leading bytes inspected for NUL during text reads and streams
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:323`).
pub const TEXT_NUL_SAMPLE_BYTES: usize = 8192;

/// Chunk size used for streaming reads and bounded byte/basis reads (64 KiB)
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:378,672,709`).
const IO_CHUNK_BYTES: usize = 64 * 1024;

/// Monotonic staging counter ensuring unique sibling staging directories even within
/// the same nanosecond.
static STAGING_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for [`LocalFileSystem`]
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:34-43`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalFileSystemConfig {
    /// Base directory for relative paths.
    pub cwd: PathBuf,
    /// Exclusive UTF-8 byte limit on each overwrite/delete diff basis. Defaults to 10 MiB.
    pub diff_basis_max_bytes: usize,
    /// Optional canonical containment root (`own-design` defense-in-depth): when `Some`,
    /// `resolve()` rejects targets outside this root (including via `..` or symlinks)
    /// with `FS_SANDBOX_DENIED`. Defaults to `None` to match upstream bare `fs-local`.
    pub confined_root: Option<PathBuf>,
    /// Pure-`std` polling interval in milliseconds for [`LocalFileSystem::watch`], bounded to
    /// `[MIN_WATCH_POLL_INTERVAL_MS, MAX_WATCH_POLL_INTERVAL_MS]` (default 100 ms).
    pub watch_poll_interval_ms: u64,
}

impl LocalFileSystemConfig {
    /// Construct a config with `cwd` and default `diff_basis_max_bytes` (10 MiB),
    /// matching bare upstream `fs-local`.
    pub fn new(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            diff_basis_max_bytes: DEFAULT_DIFF_BASIS_MAX_BYTES,
            confined_root: None,
            watch_poll_interval_ms: DEFAULT_WATCH_POLL_INTERVAL_MS,
        }
    }

    /// Construct a config whose `cwd` is also enforced as a canonical containment root.
    pub fn confined(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            cwd: root.clone(),
            diff_basis_max_bytes: DEFAULT_DIFF_BASIS_MAX_BYTES,
            confined_root: Some(root),
            watch_poll_interval_ms: DEFAULT_WATCH_POLL_INTERVAL_MS,
        }
    }

    /// Override `diff_basis_max_bytes`.
    pub fn with_diff_basis_max_bytes(mut self, max_bytes: usize) -> Self {
        self.diff_basis_max_bytes = max_bytes;
        self
    }

    /// Set an explicit canonical containment root enforced by `resolve()`.
    pub fn with_confined_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.confined_root = Some(root.into());
        self
    }

    /// Override the bounded polling interval (in milliseconds) for [`LocalFileSystem::watch`].
    pub fn with_watch_poll_interval_ms(mut self, interval_ms: u64) -> Self {
        self.watch_poll_interval_ms = interval_ms;
        self
    }
}

/// Host-filesystem provider implementing [`FileSystem`]
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:58-220`).
pub struct LocalFileSystem {
    config: LocalFileSystemConfig,
    /// Per-`target_key` locks serializing mutations so read -> guard -> publish cannot
    /// interleave (`fs-local/src/index.ts:89`).
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl LocalFileSystem {
    /// Create a [`LocalFileSystem`] from validated configuration.
    ///
    /// Rejects `diff_basis_max_bytes == 0` matching `fs-local/src/index.ts:96-100`.
    pub fn new(config: LocalFileSystemConfig) -> Result<Self, FsError> {
        if config.diff_basis_max_bytes == 0 {
            return Err(FsError::new(
                FsErrorCode::IoError,
                "fs-local: diff_basis_max_bytes must be a positive integer",
                "diff_basis_max_bytes >= 1",
                "0",
                "harness-fs::local::LocalFileSystem::new (dsh fs-local/src/index.ts:96-100)",
                "set diff_basis_max_bytes to a positive value (default 10 MiB)",
            ));
        }
        validate_watch_poll_interval_ms(config.watch_poll_interval_ms)?;
        Ok(Self {
            config,
            locks: Mutex::new(HashMap::new()),
        })
    }

    /// Borrow this provider's configuration.
    pub fn config(&self) -> &LocalFileSystemConfig {
        &self.config
    }

    /// Acquire per-target locks in deterministic lexical order to prevent deadlocks
    /// across multi-target operations such as `move_file` (`fs-local/src/index.ts:109-125`).
    pub(crate) fn with_locks<T>(
        &self,
        keys: &[&str],
        op: impl FnOnce() -> Result<T, FsError>,
    ) -> Result<T, FsError> {
        let ordered: BTreeSet<&str> = keys.iter().copied().collect();
        let mut mutexes: Vec<Arc<Mutex<()>>> = Vec::with_capacity(ordered.len());
        {
            let mut table = self
                .locks
                .lock()
                .expect("LocalFileSystem lock table mutex poisoned");
            for key in ordered {
                let entry = table
                    .entry(key.to_owned())
                    .or_insert_with(|| Arc::new(Mutex::new(())));
                mutexes.push(Arc::clone(entry));
            }
        }
        let mut guards = Vec::with_capacity(mutexes.len());
        for m in &mutexes {
            guards.push(
                m.lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            );
        }
        let outcome = op();
        drop(guards);
        outcome
    }

    fn resolve_target_raw(
        &self,
        path: &str,
        cwd_override: Option<&Path>,
    ) -> Result<(String, String), FsError> {
        let expanded = expand_home_prefix(path);
        let (display, real) = resolve_path_no_home(&self.config.cwd, &expanded, cwd_override)?;

        if let Some(ref root) = self.config.confined_root {
            let root_str = root.to_string_lossy();
            let root_display = build_display_path(&self.config.cwd, &self.config.cwd, &root_str);
            let root_real = resolve_real_path(&root_display)?;
            if !canonical_path_contains(&root_real, &real) {
                return Err(FsError::new(
                    FsErrorCode::SandboxDenied,
                    format!(
                        "cannot resolve \"{display}\": path escapes confined root \"{root_real}\""
                    ),
                    format!("path contained within \"{root_real}\""),
                    format!("resolved path \"{real}\""),
                    "harness-fs::local::LocalFileSystem::resolve (confined_root guard)",
                    "use a path inside the configured workspace root without escaping via `..` or symlinks",
                ));
            }
        }

        Ok((display, real))
    }

    fn write_inner(
        &self,
        target: &FsTarget,
        content: WritePayload<'_>,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<(FsWriteOperation, FsVersion, Option<String>), FsError> {
        let target_path = Path::new(target.target_key.as_str());
        let display = &target.display_path;
        check_aborted(abort, "write")?;

        let existing = check_write_target(target_path, display, expected)?;
        let before = match (&existing, &content) {
            (Some(_), WritePayload::Text(text))
                if text.len() < self.config.diff_basis_max_bytes =>
            {
                read_diff_basis(target_path, self.config.diff_basis_max_bytes, abort)?
            }
            _ => None,
        };

        let existing_mode = existing.as_ref().and_then(file_mode_bits);
        let create_if_absent = matches!(expected, Some(FsWriteIntent::CreateIfAbsent));
        publish_atomic(
            target_path,
            display,
            content.as_bytes(),
            existing_mode,
            create_if_absent,
            abort,
        )?;

        let operation = if existing.is_none() {
            FsWriteOperation::Create
        } else {
            FsWriteOperation::Update
        };
        let version = version_after(target_path)?;
        Ok((operation, version, before))
    }
}

impl FileSystem for LocalFileSystem {
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError> {
        check_aborted(opts.abort.as_deref(), "resolve")?;
        let (display, real) = self.resolve_target_raw(path, opts.cwd.as_deref())?;
        check_aborted(opts.abort.as_deref(), "resolve")?;
        Ok(FsTarget {
            target_key: FsTargetKey::new(real),
            display_path: display,
        })
    }

    fn process_path(&self, target: &FsTarget) -> String {
        target.target_key.as_str().to_owned()
    }

    fn process_path_from_host_path(&self, host_path: &str) -> Option<String> {
        let p = Path::new(host_path);
        if p.is_absolute() {
            Some(lexical_normalize_posix(host_path))
        } else {
            None
        }
    }

    fn file_url(&self, target: &FsTarget) -> String {
        path_to_file_url(target.target_key.as_str())
    }

    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool {
        canonical_path_contains(parent.target_key.as_str(), child.target_key.as_str())
    }

    fn stat(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Option<FsInfo>, FsError> {
        check_aborted(abort, "stat")?;
        let info = probe_metadata(Path::new(target.target_key.as_str()), true)?;
        check_aborted(abort, "stat")?;
        Ok(info.map(|m| describe_stat(&m)))
    }

    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError> {
        check_aborted(opts.abort.as_deref(), "lstat")?;
        let expanded = expand_home_prefix(path);
        if expanded.trim().is_empty() {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                "file_path must be a non-empty string",
                "non-empty path",
                "empty or whitespace-only path",
                "harness-fs::local::LocalFileSystem::lstat (dsh util/file-operations/src/index.ts:619)",
                "provide a non-empty file path",
            ));
        }
        if expanded.contains('\0') {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                "file_path must not contain NUL bytes",
                "path without NUL characters",
                "path containing NUL byte",
                "harness-fs::local::LocalFileSystem::lstat (dsh util/file-operations/src/index.ts:619)",
                "remove NUL bytes from the requested path",
            ));
        }
        let effective_cwd = opts.cwd.as_deref().unwrap_or(self.config.cwd.as_path());
        let display = build_display_path(&self.config.cwd, effective_cwd, &expanded);
        let info = probe_metadata(Path::new(&display), false)?;
        check_aborted(opts.abort.as_deref(), "lstat")?;
        Ok(info.map(|m| describe_lstat(&m)))
    }

    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError> {
        let path = Path::new(target.target_key.as_str());
        let _meta = stat_regular_file(path, &target.display_path, abort)?;
        let bytes = read_file_bytes(path, &target.display_path, "read", abort)?;
        decode_text_bytes(&bytes, "read", &target.display_path)
    }

    /// Stream the regular UTF-8 text file as decoded chunks.
    ///
    /// **Abort snapshot semantics**: because the trait signature takes a borrowed
    /// `Option<&AtomicBool>`, this method snapshots `abort` once when constructing the
    /// boxed [`TextChunkStream`] (detecting pre-existing aborts at creation time only).
    /// Callers that need live mid-stream cancellation across chunk pulls must call
    /// [`LocalFileSystem::stream_text_with_abort`] with a shared `Arc<AtomicBool>`.
    fn stream_text(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<TextChunkStream, FsError> {
        let path = Path::new(target.target_key.as_str());
        let _meta = stat_regular_file(path, &target.display_path, abort)?;
        let file = File::open(path).map_err(|e| fs_error_from_io("read", &target.display_path, &e))?;
        let abort_arc = abort.map(|flag| {
            // Snapshot/mirror atomic flag state via a shared clone only when already aborted;
            // callers passing `Option<&AtomicBool>` for stream lifetime check pre-abort here.
            // To preserve live cancellation during streaming, use `stream_text_with_abort`.
            Arc::new(AtomicBool::new(flag.load(Ordering::SeqCst)))
        });
        Ok(Box::new(StreamTextIter::new(
            file,
            target.display_path.clone(),
            abort_arc,
        )))
    }

    fn read_bytes(
        &self,
        target: &FsTarget,
        max_bytes: usize,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        let path = Path::new(target.target_key.as_str());
        let display = &target.display_path;
        let info = stat_regular_file(path, display, abort)?;
        if info.len() > max_bytes as u64 {
            return Err(FsError::new(
                FsErrorCode::TooLarge,
                format!(
                    "cannot read \"{display}\": {} bytes exceeds the {max_bytes}-byte limit",
                    info.len()
                ),
                format!("file size <= {max_bytes} bytes"),
                format!("{} bytes", info.len()),
                "harness-fs::local::LocalFileSystem::read_bytes (dsh util/file-operations/src/index.ts:661)",
                "increase max_bytes or use read_byte_range to read a bounded window",
            ));
        }

        let mut file = File::open(path).map_err(|e| fs_error_from_io("read", display, &e))?;
        let mut out = Vec::new();
        let limit_plus_one = max_bytes.saturating_add(1);
        let mut buf = vec![0u8; IO_CHUNK_BYTES.min(limit_plus_one.max(1))];
        while out.len() <= max_bytes {
            check_aborted(abort, "read")?;
            let remaining = limit_plus_one - out.len();
            let to_read = remaining.min(buf.len());
            if to_read == 0 {
                break;
            }
            let n = file
                .read(&mut buf[..to_read])
                .map_err(|e| fs_error_from_io("read", display, &e))?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        check_aborted(abort, "read")?;
        if out.len() > max_bytes {
            return Err(FsError::new(
                FsErrorCode::TooLarge,
                format!("cannot read \"{display}\": content exceeds the {max_bytes}-byte limit"),
                format!("file content <= {max_bytes} bytes"),
                format!("> {max_bytes} bytes (grew during read)"),
                "harness-fs::local::LocalFileSystem::read_bytes (dsh util/file-operations/src/index.ts:684)",
                "increase max_bytes or use read_byte_range",
            ));
        }
        Ok(out)
    }

    fn read_byte_range(
        &self,
        target: &FsTarget,
        range: FsByteRange,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        let path = Path::new(target.target_key.as_str());
        let display = &target.display_path;
        let _info = stat_regular_file(path, display, abort)?;
        check_aborted(abort, "read")?;
        if range.length == 0 {
            return Ok(Vec::new());
        }

        let mut file = File::open(path).map_err(|e| fs_error_from_io("read", display, &e))?;
        file.seek(SeekFrom::Start(range.offset))
            .map_err(|e| fs_error_from_io("read", display, &e))?;

        let mut out = Vec::with_capacity(range.length.min(IO_CHUNK_BYTES));
        let mut buf = vec![0u8; IO_CHUNK_BYTES.min(range.length)];
        while out.len() < range.length {
            check_aborted(abort, "read")?;
            let remaining = range.length - out.len();
            let to_read = remaining.min(buf.len());
            let n = file
                .read(&mut buf[..to_read])
                .map_err(|e| fs_error_from_io("read", display, &e))?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        check_aborted(abort, "read")?;
        Ok(out)
    }

    fn list_dir(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<FsDirEntry>, FsError> {
        let path = Path::new(target.target_key.as_str());
        let display = &target.display_path;
        check_aborted(abort, "list")?;

        let info = match fs::metadata(path) {
            Ok(m) => Some(m),
            Err(e) if is_absent_io_error(&e) => None,
            Err(e) => return Err(fs_error_from_io("list", display, &e)),
        };
        let Some(info) = info else {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                format!("cannot list \"{display}\": not found"),
                "existing directory",
                "target does not exist",
                "harness-fs::local::LocalFileSystem::list_dir (dsh util/file-operations/src/index.ts:595)",
                "check the directory path exists before listing",
            ));
        };
        if !info.is_dir() {
            return Err(FsError::new(
                FsErrorCode::NotDirectory,
                format!("cannot list \"{display}\": not a directory"),
                "directory target",
                entry_type_of(&info).as_str(),
                "harness-fs::local::LocalFileSystem::list_dir (dsh util/file-operations/src/index.ts:596)",
                "pass a directory path to list_dir",
            ));
        }

        let mut names = Vec::new();
        let read_dir = fs::read_dir(path).map_err(|e| fs_error_from_io("list", display, &e))?;
        for item in read_dir {
            let entry = item.map_err(|e| fs_error_from_io("list", display, &e))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();

        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            check_aborted(abort, "list")?;
            let (_, real) = self.resolve_target_raw(&name, Some(path))?;
            let child_display = build_display_path(&self.config.cwd, Path::new(display), &name);
            let child_meta = probe_metadata(Path::new(&real), true)?;
            let (entry_type, version, size) = match child_meta {
                Some(m) => {
                    let info = describe_stat(&m);
                    let file_size = if info.entry_type == FsEntryType::File {
                        info.size
                    } else {
                        None
                    };
                    (info.entry_type, Some(info.version), file_size)
                }
                None => (FsEntryType::Other, None, None),
            };
            entries.push(FsDirEntry {
                name,
                entry_type,
                target: FsTarget {
                    target_key: FsTargetKey::new(real),
                    display_path: child_display,
                },
                version,
                size,
            });
        }
        check_aborted(abort, "list")?;
        Ok(entries)
    }

    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError> {
        self.with_locks(&[target.target_key.as_str()], || {
            let (operation, version, before) =
                self.write_inner(target, WritePayload::Text(content), expected, abort)?;
            Ok(FsWriteOutcome {
                operation,
                version,
                before,
                after: normalize_lf(content),
            })
        })
    }

    fn write_bytes(
        &self,
        target: &FsTarget,
        data: &[u8],
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteBytesOutcome, FsError> {
        self.with_locks(&[target.target_key.as_str()], || {
            let (operation, version, _) =
                self.write_inner(target, WritePayload::Bytes(data), expected, abort)?;
            Ok(FsWriteBytesOutcome { operation, version })
        })
    }

    fn edit_text(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.with_locks(&[target.target_key.as_str()], || {
            let path = Path::new(target.target_key.as_str());
            let display = &target.display_path;
            check_aborted(abort, "edit")?;

            // Guard precedes matching so stale reads report FS_STALE_VERSION rather than FS_EDIT_NOT_FOUND.
            let existing = require_regular_file(path, display, "edit", expected)?;
            let (before, crlf) = read_for_edit(path, display, abort)?;
            let after = apply_literal_edit(&before, edit, display)?;
            let restored = restore_line_endings(&after, crlf);
            let mode = file_mode_bits(&existing);
            publish_atomic(path, display, restored.as_bytes(), mode, false, abort)?;
            let version = version_after(path)?;
            Ok(FsEditOutcome {
                version,
                before,
                after,
            })
        })
    }

    fn patch_text(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.with_locks(&[target.target_key.as_str()], || {
            let path = Path::new(target.target_key.as_str());
            let display = &target.display_path;
            check_aborted(abort, "patch")?;

            // Guard precedes matching so stale reads report FS_STALE_VERSION rather than FS_PATCH_MISMATCH
            // (`upstream/dsh/packages/util/file-operations/src/index.ts:800,966-972`).
            let existing = require_regular_file(path, display, "patch", expected)?;
            let (before, crlf) = read_for_edit(path, display, abort)?;
            let after = apply_patch_hunks_checked(display, &before, hunks)?;
            let restored = restore_line_endings(&after, crlf);
            let mode = file_mode_bits(&existing);
            publish_atomic(path, display, restored.as_bytes(), mode, false, abort)?;
            let version = version_after(path)?;
            Ok(FsEditOutcome {
                version,
                before,
                after,
            })
        })
    }

    fn delete_file(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsDeleteOutcome, FsError> {
        self.with_locks(&[target.target_key.as_str()], || {
            let path = Path::new(target.target_key.as_str());
            let display = &target.display_path;
            check_aborted(abort, "delete")?;
            let _existing = require_regular_file(path, display, "delete", expected)?;
            let before = read_diff_basis(path, self.config.diff_basis_max_bytes, abort)?;
            check_aborted(abort, "delete")?;
            if let Some(failure) = remove_regular_file(path, display) {
                return Err(FsError::new(
                    failure.code,
                    failure.message,
                    "removable regular file",
                    "host unlink failed",
                    "harness-fs::local::LocalFileSystem::delete_file (dsh util/file-operations/src/index.ts:817-818)",
                    "check permissions and file state before retrying delete",
                ));
            }
            Ok(FsDeleteOutcome { before })
        })
    }

    fn move_file(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
    ) -> Result<FsMoveOutcome, FsError> {
        if source.target_key == destination.target_key {
            return Err(FsError::new(
                FsErrorCode::SameTarget,
                format!("cannot move \"{}\" to itself", source.display_path),
                "distinct source and destination targets",
                format!("both resolve to \"{}\"", source.display_path),
                "harness-fs::local::LocalFileSystem::move_file (dsh fs-local/src/index.ts:215)",
                "choose a different destination path",
            ));
        }
        self.with_locks(
            &[source.target_key.as_str(), destination.target_key.as_str()],
            || {
                let src_path = Path::new(source.target_key.as_str());
                let dst_path = Path::new(destination.target_key.as_str());
                check_aborted(abort, "move")?;

                let src_info = require_regular_file(
                    src_path,
                    &source.display_path,
                    "move",
                    options.expected_source.as_ref(),
                )?;
                let dst_existing = check_write_target(
                    dst_path,
                    &destination.display_path,
                    options.expected_destination.as_ref(),
                )?;

                let (content, crlf) = read_for_edit(src_path, &source.display_path, abort)?;
                let after = match options.hunks.as_deref() {
                    Some(hunks) => {
                        apply_patch_hunks_checked(&source.display_path, &content, hunks)?
                    }
                    None => content.clone(),
                };
                let stored = restore_line_endings(&after, crlf);
                let dst_before = if dst_existing.is_some()
                    && stored.len() < self.config.diff_basis_max_bytes
                {
                    read_diff_basis(dst_path, self.config.diff_basis_max_bytes, abort)?
                } else {
                    None
                };
                let source_before = if content.len() < self.config.diff_basis_max_bytes {
                    Some(content)
                } else {
                    None
                };

                // Last cancellable checkpoint before committing both effects
                // (`util/file-operations/src/index.ts:832-835`).
                check_aborted(abort, "move")?;

                let create_if_absent = matches!(
                    options.expected_destination,
                    Some(FsWriteIntent::CreateIfAbsent)
                );
                publish_atomic(
                    dst_path,
                    &destination.display_path,
                    stored.as_bytes(),
                    file_mode_bits(&src_info),
                    create_if_absent,
                    None,
                )?;

                let operation = if dst_existing.is_none() {
                    FsWriteOperation::Create
                } else {
                    FsWriteOperation::Update
                };
                let dst_version = version_after(dst_path)?;
                let destination_outcome = FsWriteOutcome {
                    operation,
                    version: dst_version,
                    before: dst_before,
                    after,
                };

                let source_removal = match remove_regular_file(src_path, &source.display_path) {
                    None => FsMoveSourceRemoval::Deleted,
                    Some(failure) => FsMoveSourceRemoval::Retained(failure),
                };

                Ok(FsMoveOutcome {
                    source_before,
                    destination: destination_outcome,
                    source_removal,
                })
            },
        )
    }

    /// Pure-`std` polling watcher (`upstream/dsh/packages/fs/fs-local/src/index.ts:59-77`,
    /// Blood Invariant #4): watches a single file/absent path or a directory's direct entries
    /// (`depth: 0`), firing `on_event` on mtime/size/inode snapshot changes or errors until
    /// explicitly closed via [`FsWatchHandle::close`].
    fn watch(
        &self,
        target: &FsTarget,
        on_event: FsWatchCallback,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWatchHandle, FsError> {
        check_aborted(abort, "watch")?;
        let path = PathBuf::from(self.process_path(target));
        let is_directory = self
            .stat(target, abort)?
            .is_some_and(|info| info.entry_type == FsEntryType::Directory);
        check_aborted(abort, "watch")?;
        start_local_poll_watch(
            path,
            target.display_path.clone(),
            is_directory,
            self.config.watch_poll_interval_ms,
            on_event,
            abort,
        )
    }
}

impl LocalFileSystem {
    /// Stream UTF-8 text chunks with a live shared `Arc<AtomicBool>` abort flag checked
    /// between every 64 KiB chunk (`upstream/dsh/packages/fs/fs-local/src/fsio.ts:154-174`).
    pub fn stream_text_with_abort(
        &self,
        target: &FsTarget,
        abort: Option<Arc<AtomicBool>>,
    ) -> Result<TextChunkStream, FsError> {
        let path = Path::new(target.target_key.as_str());
        let _meta = stat_regular_file(path, &target.display_path, abort.as_deref())?;
        let file = File::open(path).map_err(|e| fs_error_from_io("read", &target.display_path, &e))?;
        Ok(Box::new(StreamTextIter::new(
            file,
            target.display_path.clone(),
            abort,
        )))
    }
}

enum WritePayload<'a> {
    Text(&'a str),
    Bytes(&'a [u8]),
}

impl<'a> WritePayload<'a> {
    fn as_bytes(&self) -> &'a [u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::Bytes(b) => b,
        }
    }
}

/// Replace a leading `~` or `~/` with the current user's `$HOME` directory
/// (`upstream/dsh/packages/fs/fs-local/src/fsio.ts:82-86`).
///
/// `~user` and later `~` segments stay literal.
pub fn expand_home_prefix(requested: &str) -> String {
    let home = env::var("HOME").ok();
    expand_home_prefix_with(requested, home.as_deref())
}

/// Deterministic helper for [`expand_home_prefix`] taking an explicit home directory.
pub fn expand_home_prefix_with(requested: &str, home: Option<&str>) -> String {
    if requested == "~" || requested.starts_with("~/") {
        if let Some(h) = home {
            return format!("{h}{}", &requested[1..]);
        }
    }
    requested.to_owned()
}

/// Resolve a path to `(display, real)` without `~` home expansion, shared by
/// [`LocalFileSystem`] (after `expand_home_prefix`) and [`crate::exec_host::LocalExecHostFileRunner`]
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:550-581`).
pub(crate) fn resolve_path_no_home(
    base_cwd: &Path,
    path: &str,
    cwd_override: Option<&Path>,
) -> Result<(String, String), FsError> {
    if path.trim().is_empty() {
        return Err(FsError::new(
            FsErrorCode::NotFound,
            "file_path must be a non-empty string",
            "non-empty path",
            "empty or whitespace-only path",
            "harness-fs::local::resolve_path_no_home (dsh util/file-operations/src/index.ts:551)",
            "provide a non-empty file path",
        ));
    }
    if path.contains('\0') {
        return Err(FsError::new(
            FsErrorCode::NotFound,
            "file_path must not contain NUL bytes",
            "path without NUL characters",
            "path containing NUL byte",
            "harness-fs::local::resolve_path_no_home",
            "remove NUL bytes from the requested path",
        ));
    }
    let effective_cwd = cwd_override.unwrap_or(base_cwd);
    let display = build_display_path(base_cwd, effective_cwd, path);
    let real = resolve_real_path(&display)?;
    Ok((display, real))
}

/// Build the caller-facing display path matching `displayPath`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:539-547`).
///
/// On POSIX, paths containing `..` retain physical parent traversal before `realpath`
/// resolves them; paths without `..` are lexically normalized.
pub(crate) fn build_display_path(base_cwd: &Path, req_cwd: &Path, requested: &str) -> String {
    let abs_cwd = if req_cwd.is_absolute() {
        req_cwd.to_string_lossy().into_owned()
    } else {
        format!(
            "{}/{}",
            base_cwd.to_string_lossy(),
            req_cwd.to_string_lossy()
        )
    };
    let raw = if Path::new(requested).is_absolute() {
        requested.to_owned()
    } else {
        format!("{abs_cwd}/{requested}")
    };
    if has_parent_segment(&raw) {
        raw
    } else {
        lexical_normalize_posix(&raw)
    }
}

fn has_parent_segment(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..")
}

/// Lexically collapse `.` and repeated `/` in a POSIX path (also collapsing `..` when
/// called for canonical absolute host path normalization).
fn lexical_normalize_posix(path: &str) -> String {
    let is_abs = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if let Some(last) = parts.last() {
                    if *last != ".." {
                        parts.pop();
                        continue;
                    }
                }
                if !is_abs {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

/// Split a POSIX path into `(dirname, basename)` without collapsing `..` (matching Node
/// `path.posix.dirname` / `path.posix.basename` so `resolve_real_path` detects `..`
/// crossing a missing directory).
fn posix_dirname_basename(path: &str) -> (&str, &str) {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return ("/", "");
    }
    match trimmed.rfind('/') {
        None => (".", trimmed),
        Some(0) => ("/", &trimmed[1..]),
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
    }
}

/// Resolve a POSIX path to its realpath identity, walking up to the nearest existing
/// ancestor when the target does not yet exist
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:550-581`).
fn resolve_real_path(display: &str) -> Result<String, FsError> {
    match fs::canonicalize(display) {
        Ok(real) => return Ok(real.to_string_lossy().into_owned()),
        Err(e) if is_not_dir_io_error(&e) => {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                format!("cannot resolve \"{display}\": a parent path segment is not a directory"),
                "directory ancestor segments",
                "non-directory parent segment (ENOTDIR)",
                "harness-fs::local::resolve_real_path (dsh util/file-operations/src/index.ts:557)",
                "verify all parent components in the path are directories",
            )
            .with_cause(e.to_string()));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(fs_error_from_io("resolve", display, &e));
        }
        Err(_) => {}
    }

    let (mut ancestor, first_leaf) = posix_dirname_basename(display);
    let mut missing: Vec<String> = Vec::new();
    if !first_leaf.is_empty() {
        missing.push(first_leaf.to_owned());
    }

    loop {
        match fs::canonicalize(ancestor) {
            Ok(real_ancestor) => {
                if missing.iter().any(|seg| seg == "..") {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        format!(
                            "cannot resolve \"{display}\": parent traversal crosses a missing directory"
                        ),
                        "existing ancestor before `..` traversal",
                        "missing directory crossed by `..`",
                        "harness-fs::local::resolve_real_path (dsh util/file-operations/src/index.ts:567)",
                        "remove `..` segments crossing non-existent directories",
                    ));
                }
                let mut joined = real_ancestor;
                for seg in &missing {
                    if seg != "." && !seg.is_empty() {
                        joined.push(seg);
                    }
                }
                return Ok(joined.to_string_lossy().into_owned());
            }
            Err(e) if is_not_dir_io_error(&e) => {
                return Err(FsError::new(
                    FsErrorCode::NotFound,
                    format!("cannot resolve \"{display}\": a parent path segment is not a directory"),
                    "directory ancestor segments",
                    "non-directory parent segment (ENOTDIR)",
                    "harness-fs::local::resolve_real_path (dsh util/file-operations/src/index.ts:557)",
                    "verify all parent components in the path are directories",
                )
                .with_cause(e.to_string()));
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => {
                return Err(fs_error_from_io("resolve", display, &e));
            }
            Err(_) => {
                let (next_ancestor, leaf) = posix_dirname_basename(ancestor);
                if next_ancestor == ancestor {
                    return Ok(display.to_owned());
                }
                if !leaf.is_empty() {
                    missing.insert(0, leaf.to_owned());
                }
                ancestor = next_ancestor;
            }
        }
    }
}

/// Component-wise canonical containment test (`parent == child` or `child` strictly under `parent`)
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:148-151`).
pub(crate) fn canonical_path_contains(parent: &str, child: &str) -> bool {
    let parent_norm = lexical_normalize_posix(parent);
    let child_norm = lexical_normalize_posix(child);
    let parent_components: Vec<Component<'_>> = Path::new(&parent_norm).components().collect();
    let child_components: Vec<Component<'_>> = Path::new(&child_norm).components().collect();
    if child_components.len() < parent_components.len() {
        return false;
    }
    child_components[..parent_components.len()] == parent_components[..]
}

/// Encode a canonical POSIX absolute path as a `file://` URI
/// (`upstream/dsh/packages/fs/fs-local/src/index.ts:144-146`).
pub(crate) fn path_to_file_url(path: &str) -> String {
    let mut out = String::with_capacity("file://".len() + path.len() + 8);
    out.push_str("file://");
    for &b in path.as_bytes() {
        let safe = b == b'/'
            || b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.' | b'_' | b'~' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=' | b':' | b'@'
            );
        if safe {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

/// High-resolution stat version token matching `versionOf`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:261`):
/// `${dev}:${ino}:${size}:${mtimeNs}:${ctimeNs}`.
pub(crate) fn version_of_metadata(meta: &Metadata) -> FsVersion {
    #[cfg(unix)]
    {
        let mtime_ns =
            (meta.mtime() as i128) * 1_000_000_000_i128 + (meta.mtime_nsec() as i128);
        let ctime_ns =
            (meta.ctime() as i128) * 1_000_000_000_i128 + (meta.ctime_nsec() as i128);
        FsVersion::new(format!(
            "{}:{}:{}:{}:{}",
            meta.dev(),
            meta.ino(),
            meta.size(),
            mtime_ns,
            ctime_ns
        ))
    }
    #[cfg(not(unix))]
    {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        FsVersion::new(format!("0:0:{}:{mtime_ns}:0", meta.len()))
    }
}

pub(crate) fn file_mode_bits(meta: &Metadata) -> Option<u32> {
    #[cfg(unix)]
    {
        Some(meta.mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

pub(crate) fn entry_type_of(meta: &Metadata) -> FsEntryType {
    let ft = meta.file_type();
    if ft.is_file() {
        FsEntryType::File
    } else if ft.is_dir() {
        FsEntryType::Directory
    } else {
        FsEntryType::Other
    }
}

pub(crate) fn path_entry_type_of(meta: &Metadata) -> FsPathEntryType {
    let ft = meta.file_type();
    if ft.is_symlink() {
        FsPathEntryType::Symlink
    } else if ft.is_file() {
        FsPathEntryType::File
    } else if ft.is_dir() {
        FsPathEntryType::Directory
    } else {
        FsPathEntryType::Other
    }
}

fn describe_stat(meta: &Metadata) -> FsInfo {
    FsInfo {
        version: version_of_metadata(meta),
        entry_type: entry_type_of(meta),
        size: Some(meta.len()),
    }
}

fn describe_lstat(meta: &Metadata) -> FsPathInfo {
    FsPathInfo {
        version: version_of_metadata(meta),
        entry_type: path_entry_type_of(meta),
        size: Some(meta.len()),
    }
}

pub(crate) fn probe_metadata(path: &Path, follow: bool) -> Result<Option<Metadata>, FsError> {
    let res = if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    match res {
        Ok(m) => Ok(Some(m)),
        Err(e) if is_absent_io_error(&e) => Ok(None),
        Err(e) => Err(fs_error_from_io("stat", &path.to_string_lossy(), &e)),
    }
}

pub(crate) fn stat_regular_file(
    path: &Path,
    display: &str,
    abort: Option<&AtomicBool>,
) -> Result<Metadata, FsError> {
    check_aborted(abort, "read")?;
    let meta = fs::metadata(path).map_err(|e| fs_error_from_io("read", display, &e))?;
    if !meta.is_file() {
        return Err(FsError::new(
            FsErrorCode::NotRegularFile,
            format!("cannot read \"{display}\": not a regular file"),
            "regular file",
            entry_type_of(&meta).as_str(),
            "harness-fs::local::stat_regular_file (dsh util/file-operations/src/index.ts:355-364)",
            "pass a regular file path instead of a directory or special file",
        ));
    }
    Ok(meta)
}

pub(crate) fn require_regular_file(
    path: &Path,
    display: &str,
    verb: &str,
    expected: Option<&FsVersion>,
) -> Result<Metadata, FsError> {
    let existing = probe_metadata(path, true)?;
    let Some(existing) = existing else {
        return Err(FsError::new(
            FsErrorCode::StaleVersion,
            format!("cannot {verb} \"{display}\": file changed since it was read"),
            "existing regular file matching observed version",
            "target is absent",
            "harness-fs::local::require_regular_file (dsh util/file-operations/src/index.ts:278-283)",
            "re-read the file or check that it still exists",
        ));
    };
    if !existing.is_file() {
        return Err(FsError::new(
            FsErrorCode::NotRegularFile,
            format!("cannot {verb} \"{display}\": not a regular file"),
            "regular file",
            entry_type_of(&existing).as_str(),
            "harness-fs::local::require_regular_file (dsh util/file-operations/src/index.ts:280)",
            "target a regular file rather than a directory or special file",
        ));
    }
    if let Some(exp) = expected {
        if version_of_metadata(&existing) != *exp {
            return Err(FsError::new(
                FsErrorCode::StaleVersion,
                format!("cannot {verb} \"{display}\": file changed since it was read"),
                "file version matching observed version",
                "file modified externally since observation",
                "harness-fs::local::require_regular_file (dsh util/file-operations/src/index.ts:281)",
                "re-read the file to obtain its current version before retrying",
            ));
        }
    }
    Ok(existing)
}

pub(crate) fn check_write_target(
    path: &Path,
    display: &str,
    expected: Option<&FsWriteIntent>,
) -> Result<Option<Metadata>, FsError> {
    let existing = probe_metadata(path, true)?;
    if let Some(ref meta) = existing {
        if !meta.is_file() {
            return Err(FsError::new(
                FsErrorCode::NotRegularFile,
                format!("cannot write \"{display}\": not a regular file"),
                "regular file or absent target",
                entry_type_of(meta).as_str(),
                "harness-fs::local::check_write_target (dsh util/file-operations/src/index.ts:286)",
                "write to a regular file path, not a directory or special file",
            ));
        }
    }
    match expected {
        Some(FsWriteIntent::ReplaceIfVersion { version }) => {
            let Some(ref meta) = existing else {
                return Err(FsError::new(
                    FsErrorCode::StaleVersion,
                    format!("cannot write \"{display}\": file no longer exists"),
                    "existing file matching observed version",
                    "target is absent",
                    "harness-fs::local::check_write_target (dsh util/file-operations/src/index.ts:288)",
                    "re-read or confirm absence before writing",
                ));
            };
            if version_of_metadata(meta) != *version {
                return Err(FsError::new(
                    FsErrorCode::StaleVersion,
                    format!("cannot write \"{display}\": file changed since it was read"),
                    "file version matching observed version",
                    "file version differs from observed version",
                    "harness-fs::local::check_write_target (dsh util/file-operations/src/index.ts:289)",
                    "re-read the file before overwriting it",
                ));
            }
        }
        Some(FsWriteIntent::CreateIfAbsent) => {
            if existing.is_some() {
                return Err(FsError::new(
                    FsErrorCode::NotObserved,
                    format!("cannot overwrite existing \"{display}\" without reading it first"),
                    "absent target for guarded createIfAbsent",
                    "target already exists",
                    "harness-fs::local::check_write_target (dsh util/file-operations/src/index.ts:291)",
                    "read the existing file first before overwriting it",
                ));
            }
        }
        None => {}
    }
    Ok(existing)
}

pub(crate) fn version_after(path: &Path) -> Result<FsVersion, FsError> {
    match probe_metadata(path, true)? {
        Some(meta) => Ok(version_of_metadata(&meta)),
        None => Ok(FsVersion::new(format!("missing:{}", path.to_string_lossy()))),
    }
}

/// Normalize CRLF line endings to LF (`upstream/dsh/packages/util/file-operations/src/index.ts:302`).
pub(crate) fn normalize_lf(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Detect whether CRLF pairs outnumber lone LF newlines in the first 4096 characters
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:303-307`).
fn detect_crlf(raw: &str) -> bool {
    let sample_end = raw
        .char_indices()
        .nth(4096)
        .map(|(idx, _)| idx)
        .unwrap_or(raw.len());
    let sample = &raw[..sample_end];
    let crlf_count = sample.matches("\r\n").count();
    let total_lf = sample.matches('\n').count();
    let lone_lf = total_lf.saturating_sub(crlf_count);
    crlf_count > lone_lf
}

/// Restore CRLF line endings when the original file used CRLF
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:308`).
pub(crate) fn restore_line_endings(content: &str, crlf: bool) -> String {
    if crlf {
        normalize_lf(content).replace('\n', "\r\n")
    } else {
        content.to_owned()
    }
}

/// Reject binary (NUL byte) and invalid UTF-8 content, stripping a leading UTF-8 BOM
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:310-346`).
fn decode_text_bytes(bytes: &[u8], verb: &str, display: &str) -> Result<String, FsError> {
    let sample = if verb == "read" {
        &bytes[..bytes.len().min(TEXT_NUL_SAMPLE_BYTES)]
    } else {
        bytes
    };
    if sample.contains(&0) {
        return Err(FsError::new(
            FsErrorCode::NotText,
            format!("cannot {verb} \"{display}\": binary file"),
            "UTF-8 text without NUL bytes",
            "NUL byte detected in file content",
            "harness-fs::local::decode_text_bytes (dsh util/file-operations/src/index.ts:311)",
            "use read_bytes / write_bytes for binary files",
        ));
    }
    let decoded = std::str::from_utf8(bytes).map_err(|e| {
        FsError::new(
            FsErrorCode::NotText,
            format!("cannot {verb} \"{display}\": invalid UTF-8 text"),
            "valid UTF-8 byte sequence",
            format!("invalid UTF-8 at byte {}", e.valid_up_to()),
            "harness-fs::local::decode_text_bytes (dsh util/file-operations/src/index.ts:317)",
            "use read_bytes for non-UTF-8 files",
        )
        .with_cause(e.to_string())
    })?;
    Ok(decoded.strip_prefix('\u{FEFF}').unwrap_or(decoded).to_owned())
}

fn read_file_bytes(
    path: &Path,
    display: &str,
    verb: &str,
    abort: Option<&AtomicBool>,
) -> Result<Vec<u8>, FsError> {
    check_aborted(abort, verb)?;
    let bytes = fs::read(path).map_err(|e| fs_error_from_io(verb, display, &e))?;
    check_aborted(abort, verb)?;
    Ok(bytes)
}

pub(crate) fn read_for_edit(
    path: &Path,
    display: &str,
    abort: Option<&AtomicBool>,
) -> Result<(String, bool), FsError> {
    let bytes = read_file_bytes(path, display, "edit", abort)?;
    let raw = decode_text_bytes(&bytes, "edit", display)?;
    let crlf = detect_crlf(&raw);
    Ok((normalize_lf(&raw), crlf))
}

/// Best-effort bounded LF-normalized diff basis matching `basis`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:369-397`).
///
/// Returns `Ok(None)` for non-regular, at/above-limit, binary, non-UTF-8, resized, or
/// unreadable prior files; propagates `FS_ABORTED`.
pub(crate) fn read_diff_basis(
    path: &Path,
    max_bytes: usize,
    abort: Option<&AtomicBool>,
) -> Result<Option<String>, FsError> {
    check_aborted(abort, "read")?;
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    check_aborted(abort, "read")?;
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return Ok(None),
    };
    check_aborted(abort, "read")?;
    if !meta.is_file() || meta.len() >= max_bytes as u64 {
        return Ok(None);
    }
    let opened_size = meta.len() as usize;
    let mut buf = Vec::with_capacity(opened_size + 1);
    let mut chunk = vec![0u8; IO_CHUNK_BYTES.min(opened_size + 1)];
    while buf.len() < opened_size + 1 {
        check_aborted(abort, "read")?;
        let remaining = (opened_size + 1) - buf.len();
        let to_read = remaining.min(chunk.len());
        match file.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => return Ok(None),
        }
    }
    check_aborted(abort, "read")?;
    if buf.len() != opened_size {
        return Ok(None);
    }
    let display = path.to_string_lossy();
    match decode_text_bytes(&buf, "edit", &display) {
        Ok(raw) => Ok(Some(normalize_lf(&raw))),
        Err(_) => Ok(None),
    }
}

/// Literal replacement on LF-normalized text matching `literalEdit`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:399-410`).
pub(crate) fn apply_literal_edit(
    content: &str,
    edit: &FsEditRequest,
    display: &str,
) -> Result<String, FsError> {
    let old_string = normalize_lf(&edit.old_string);
    if old_string.is_empty() {
        return Err(FsError::new(
            FsErrorCode::EditNotFound,
            "old_string must be a non-empty string",
            "non-empty old_string",
            "empty old_string",
            "harness-fs::local::apply_literal_edit (dsh util/file-operations/src/index.ts:401)",
            "supply non-empty literal text to match",
        ));
    }
    let matches = content.matches(&old_string).count();
    if matches == 0 {
        return Err(FsError::new(
            FsErrorCode::EditNotFound,
            format!("old_string was not found in \"{display}\""),
            "at least one literal match of old_string",
            "0 matches",
            "harness-fs::local::apply_literal_edit (dsh util/file-operations/src/index.ts:404)",
            "re-read the file and provide exact literal text matching its current content",
        ));
    }
    if !edit.replace_all && matches > 1 {
        return Err(FsError::new(
            FsErrorCode::AmbiguousEdit,
            format!(
                "old_string matched {matches} times in \"{display}\"; provide a more specific old_string or set replace_all to true"
            ),
            "unique match (1 occurrence) when replace_all is false",
            format!("{matches} occurrences"),
            "harness-fs::local::apply_literal_edit (dsh util/file-operations/src/index.ts:406)",
            "include more surrounding context in old_string or set replace_all=true",
        ));
    }
    let new_string = normalize_lf(&edit.new_string);
    Ok(content.replace(&old_string, &new_string))
}

/// Apply parsed patch hunks to LF-normalized content, mapping match failures to
/// `FS_PATCH_MISMATCH` (`upstream/dsh/packages/util/file-operations/src/index.ts:910-920`).
pub(crate) fn apply_patch_hunks_checked(
    display: &str,
    content: &str,
    hunks: &[PatchHunk],
) -> Result<String, FsError> {
    match apply_hunks(content, hunks) {
        ApplyHunksResult::Ok { after } => Ok(after),
        ApplyHunksResult::Err { failure } => Err(FsError::new(
            FsErrorCode::PatchMismatch,
            format!(
                "cannot patch \"{display}\": hunk at patch line {} ({}) does not match",
                failure.hunk_line_number, failure.stage
            ),
            format!(
                "matching {} lines at or after line index {}",
                failure.stage, failure.search_start
            ),
            format!(
                "hunk at patch line {} failed to match pattern {:?}",
                failure.hunk_line_number, failure.pattern
            ),
            "harness-fs::local::apply_patch_hunks_checked (dsh util/file-operations/src/index.ts:914)",
            "re-read the file and update the hunk context/old lines to match current content",
        )),
    }
}

/// Linear-style private sibling staging directory for atomic file publication
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:471-534`;
/// Blood `ownership.txt:39-48` Invariant #4).
#[must_use = "StagingDir must be explicitly committed via commit_link/commit_rename or aborted"]
struct StagingDir {
    dir: PathBuf,
    temp_path: PathBuf,
    cleaned: bool,
}

impl StagingDir {
    fn create(
        target_path: &Path,
        display: &str,
        content: &[u8],
        preserve_mode: Option<u32>,
    ) -> Result<Self, FsError> {
        let parent = target_path.parent().unwrap_or_else(|| Path::new("/"));
        let basename = target_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".to_owned());

        fs::create_dir_all(parent).map_err(|e| map_write_io_error(display, &e))?;

        let pid = std::process::id();
        let seq = STAGING_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir_name = format!(".{basename}.{pid}.{nanos:x}.{seq:x}.tmpdir");
        let dir = parent.join(dir_name);
        let temp_path = dir.join(format!("{basename}.tmp"));

        let mut dir_builder = fs::DirBuilder::new();
        #[cfg(unix)]
        dir_builder.mode(0o700);
        dir_builder
            .create(&dir)
            .map_err(|e| map_write_io_error(display, &e))?;

        let staging = Self {
            dir,
            temp_path,
            cleaned: false,
        };

        #[cfg(unix)]
        if let Err(e) = fs::set_permissions(&staging.dir, fs::Permissions::from_mode(0o700)) {
            staging.abort();
            return Err(map_write_io_error(display, &e));
        }

        let write_result = (|| -> io::Result<()> {
            let mut open = OpenOptions::new();
            open.write(true).create_new(true);
            #[cfg(unix)]
            open.mode(0o600);
            let mut file = open.open(&staging.temp_path)?;
            #[cfg(unix)]
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(content)?;
            file.sync_all()?;
            #[cfg(unix)]
            if let Some(mode) = preserve_mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            drop(file);
            Ok(())
        })();

        if let Err(e) = write_result {
            staging.abort();
            return Err(map_write_io_error(display, &e));
        }
        Ok(staging)
    }

    fn commit_link(mut self, target_path: &Path, display: &str) -> Result<(), FsError> {
        let res = fs::hard_link(&self.temp_path, target_path);
        match res {
            Ok(()) => {
                // Target is committed; best-effort cleanup of owner-only staging dir.
                let _ = fs::remove_dir_all(&self.dir);
                self.cleaned = true;
                Ok(())
            }
            Err(link_err) => {
                let err = classify_guarded_create_failure(&link_err, target_path, display);
                self.abort();
                Err(err)
            }
        }
    }

    fn commit_rename(mut self, target_path: &Path, display: &str) -> Result<(), FsError> {
        let res = fs::rename(&self.temp_path, target_path);
        match res {
            Ok(()) => {
                let _ = fs::remove_dir_all(&self.dir);
                self.cleaned = true;
                Ok(())
            }
            Err(rename_err) => {
                self.abort();
                Err(map_write_io_error(display, &rename_err))
            }
        }
    }

    fn abort(mut self) {
        if !self.cleaned {
            let _ = fs::remove_dir_all(&self.dir);
            self.cleaned = true;
        }
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = fs::remove_dir_all(&self.dir);
            self.cleaned = true;
        }
    }
}

pub(crate) fn publish_atomic(
    target_path: &Path,
    display: &str,
    content: &[u8],
    preserve_mode: Option<u32>,
    create_if_absent: bool,
    abort: Option<&AtomicBool>,
) -> Result<(), FsError> {
    check_aborted(abort, "write")?;
    let staging = StagingDir::create(target_path, display, content, preserve_mode)?;
    if let Err(e) = check_aborted(abort, "write") {
        staging.abort();
        return Err(e);
    }
    if create_if_absent {
        staging.commit_link(target_path, display)
    } else {
        staging.commit_rename(target_path, display)
    }
}

fn map_write_io_error(display: &str, err: &io::Error) -> FsError {
    if is_permission_io_error(err) {
        FsError::new(
            FsErrorCode::PermissionDenied,
            format!("cannot write \"{display}\": permission denied"),
            "writable target directory and file",
            err.to_string(),
            "harness-fs::local::map_write_io_error (dsh util/file-operations/src/index.ts:449)",
            "verify write permissions on the target directory and file",
        )
        .with_cause(err.to_string())
    } else {
        FsError::new(
            FsErrorCode::IoError,
            format!("cannot write \"{display}\": {err}"),
            "successful atomic write",
            err.to_string(),
            "harness-fs::local::map_write_io_error (dsh util/file-operations/src/index.ts:450)",
            "inspect host I/O condition and retry",
        )
        .with_cause(err.to_string())
    }
}

fn classify_guarded_create_failure(
    link_err: &io::Error,
    target_path: &Path,
    display: &str,
) -> FsError {
    let existing = match fs::symlink_metadata(target_path) {
        Ok(m) => Some(m),
        Err(e) if is_absent_io_error(&e) => None,
        Err(e) => {
            return FsError::new(
                FsErrorCode::IoError,
                format!("cannot write \"{display}\": {e}"),
                "inspectable destination after guarded create failure",
                e.to_string(),
                "harness-fs::local::classify_guarded_create_failure (dsh util/file-operations/src/index.ts:457)",
                "inspect filesystem permissions and target state",
            )
            .with_cause(e.to_string());
        }
    };
    if let Some(ref meta) = existing {
        if !meta.is_file() {
            return FsError::new(
                FsErrorCode::NotRegularFile,
                format!("cannot write \"{display}\": not a regular file"),
                "absent path or regular file",
                path_entry_type_of(meta).as_str(),
                "harness-fs::local::classify_guarded_create_failure (dsh util/file-operations/src/index.ts:460)",
                "target a regular file path instead of a directory or special file",
            )
            .with_cause(link_err.to_string());
        }
    }
    if existing.is_some() || is_already_exists_io_error(link_err) {
        return FsError::new(
            FsErrorCode::NotObserved,
            format!("cannot overwrite existing \"{display}\" without reading it first"),
            "absent target for guarded createIfAbsent",
            "target already exists",
            "harness-fs::local::classify_guarded_create_failure (dsh util/file-operations/src/index.ts:461-463)",
            "read the file first before overwriting it",
        )
        .with_cause(link_err.to_string());
    }
    FsError::new(
        FsErrorCode::IoError,
        format!("cannot write \"{display}\": {link_err}"),
        "successful guarded creation link",
        link_err.to_string(),
        "harness-fs::local::classify_guarded_create_failure (dsh util/file-operations/src/index.ts:464)",
        "inspect filesystem link support and retry",
    )
    .with_cause(link_err.to_string())
}

pub(crate) fn remove_regular_file(path: &Path, display: &str) -> Option<FsMoveSourceFailure> {
    match fs::remove_file(path) {
        Ok(()) => None,
        Err(e) => {
            let code = if is_permission_io_error(&e) {
                FsErrorCode::PermissionDenied
            } else {
                FsErrorCode::IoError
            };
            Some(FsMoveSourceFailure {
                code,
                message: format!("cannot delete \"{display}\": {e}"),
            })
        }
    }
}

/// Chunked UTF-8 text stream implementing `streamWholeText` + `op: 'text'`
/// (`upstream/dsh/packages/fs/fs-local/src/fsio.ts:154-174`,
/// `upstream/dsh/packages/util/file-operations/src/index.ts:631-656`).
struct StreamTextIter {
    file: File,
    display: String,
    abort: Option<Arc<AtomicBool>>,
    tail: Vec<u8>,
    offset: u64,
    finished: bool,
    buf: Vec<u8>,
}

impl StreamTextIter {
    fn new(file: File, display: String, abort: Option<Arc<AtomicBool>>) -> Self {
        Self {
            file,
            display,
            abort,
            tail: Vec::with_capacity(4),
            offset: 0,
            finished: false,
            buf: vec![0u8; IO_CHUNK_BYTES],
        }
    }

    fn decode_step(&mut self, bytes: &[u8], is_final: bool) -> Result<String, FsError> {
        let sampled_len = if self.offset < TEXT_NUL_SAMPLE_BYTES as u64 {
            let remaining = (TEXT_NUL_SAMPLE_BYTES as u64 - self.offset) as usize;
            bytes.len().min(remaining)
        } else {
            0
        };
        if bytes[..sampled_len].contains(&0) {
            return Err(FsError::new(
                FsErrorCode::NotText,
                format!("cannot read \"{}\": binary file", self.display),
                "UTF-8 text without NUL bytes in leading 8192-byte sample",
                "NUL byte detected in leading sample",
                "harness-fs::local::StreamTextIter::decode_step (dsh util/file-operations/src/index.ts:635-636)",
                "use read_bytes for binary files",
            ));
        }

        let stream_start = self.offset == 0 && self.tail.is_empty();
        let mut joined = Vec::with_capacity(self.tail.len() + bytes.len());
        joined.extend_from_slice(&self.tail);
        joined.extend_from_slice(bytes);

        let max_cut = if is_final { 0 } else { 3.min(joined.len()) };
        for cut in 0..=max_cut {
            let split = joined.len() - cut;
            let rest = &joined[split..];
            if cut > 0 && !is_unfinished_utf8_sequence(rest) {
                continue;
            }
            if let Ok(text) = std::str::from_utf8(&joined[..split]) {
                let text = if stream_start {
                    text.strip_prefix('\u{FEFF}').unwrap_or(text)
                } else {
                    text
                };
                let owned = text.to_owned();
                self.tail.clear();
                self.tail.extend_from_slice(rest);
                self.offset += bytes.len() as u64;
                return Ok(owned);
            }
        }

        Err(FsError::new(
            FsErrorCode::NotText,
            format!("cannot read \"{}\": invalid UTF-8 text", self.display),
            "valid UTF-8 byte sequence",
            "invalid or truncated UTF-8 sequence",
            "harness-fs::local::StreamTextIter::decode_step (dsh util/file-operations/src/index.ts:655)",
            "use read_bytes for non-UTF-8 files",
        ))
    }
}

impl Iterator for StreamTextIter {
    type Item = Result<String, FsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        loop {
            if let Err(e) = check_aborted(self.abort.as_deref(), "read") {
                self.finished = true;
                return Some(Err(e));
            }
            let n = match self.file.read(&mut self.buf) {
                Ok(n) => n,
                Err(e) => {
                    self.finished = true;
                    return Some(Err(fs_error_from_io("read", &self.display, &e)));
                }
            };
            if n == 0 {
                self.finished = true;
                match self.decode_step(&[], true) {
                    Ok(s) if s.is_empty() => return None,
                    Ok(s) => return Some(Ok(s)),
                    Err(e) => return Some(Err(e)),
                }
            }
            let chunk = self.buf[..n].to_vec();
            match self.decode_step(&chunk, false) {
                Ok(s) if s.is_empty() => continue,
                Ok(s) => return Some(Ok(s)),
                Err(e) => {
                    self.finished = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Length of a UTF-8 multi-byte sequence started by `lead`, or `0` if invalid lead byte
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:330-335`).
fn utf8_sequence_length(lead: u8) -> usize {
    match lead {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// Returns `true` when `bytes` is the valid leading prefix of an incomplete UTF-8 character
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:337-343`).
pub(crate) fn is_unfinished_utf8_sequence(bytes: &[u8]) -> bool {
    let Some(&lead) = bytes.first() else {
        return false;
    };
    let expected = utf8_sequence_length(lead);
    if expected == 0 || bytes.len() >= expected {
        return false;
    }
    bytes[1..].iter().all(|&b| (b & 0xC0) == 0x80)
}
