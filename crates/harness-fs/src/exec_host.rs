//! Execution-host filesystem routing layer (`ExecHostFiles`, `ExecHostFileSystem`),
//! file-operation request/result protocol, error & availability classification, and
//! in-process local adapter (`LocalExecHostFileRunner`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs-exec-host/src/index.ts:1-222`:
//!     - `:25-29` (`ExecHostFileOperations` operation set: `resolve`, `processPath`, `stat`,
//!       `lstat`, `readText`, `streamText`, `readBytes`, `readByteRange`, `listDir`,
//!       `writeText`, `writeBytes`, `editText`, `patchText`, `deleteFile`, `moveFile`,
//!       and `readRegular`; `watch` intentionally excluded so `FileSystem::watch` keeps
//!       its default `FS_IO_ERROR`)
//!     - `:31-57` (`info`, `operation`, `results` schema for all 15 `FileOperationResults`)
//!     - `:64-73` (`SANDBOX_DENIED`, `SANDBOX_UNAVAILABLE` seam code literals)
//!     - `:78-112` (`subject` verb/display table and `runError` classification)
//!     - `:115-118` (`UNAVAILABLE_CODES` 6 availability failure codes)
//!     - `:120-141` (`streamText` bounded `readByteRange` loop, 8192-byte NUL sample,
//!       incremental fatal UTF-8 decoding)
//!     - `:143-176` (`ExecHostFiles`, `unavailableMessage` including single-level `FsError`
//!       `cause` unwrapping, lazy constructor contacting no exec host)
//!     - `:183-221` (`files(handle)`, `capacity = floor((maxMessageBytes - 4096) / 2)`,
//!       `targetKey = handle + NUL + realpath`, `pathOf` after last NUL, per-mutation
//!       `sandboxPolicy` propagation with unconfined reads, `streamText` chunk clamping
//!       `max(1, min(64 KiB, 2 * capacity))`, `readBytes` cap `min(maxBytes, 2 * capacity)`)
//!   - `upstream/dsh/packages/util/file-operations/src/index.ts:81-196,256-258,595-656,690-1012`
//!     (`FileOperationRequest`, `FileOperationInfo`, `FileOperationResults`,
//!     `RegularReadResult`, `SharedFileOperations`, `fileOperations`, `fits` message-size
//!     checks, `patchText` `load`->`applyHunks`->`store`, `moveFile` `load`->`applyHunks`->`move`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (narrow capability seam isolating host/remote
//!     I/O behind [`ExecHostFileRunner`]; `harness-core` retains zero ambient side effects,
//!     Invariant #3)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums [`FileOperationRequest`],
//!     [`FileOperationResult`], [`FileOperationReadRegular`], [`RegularReadResult`], and
//!     [`ExecHostFsError`] making invalid/mismatched states unrepresentable)
//!   - `upstream/blood-guide/traps.txt` (saturating arithmetic for capacity/margin underflow
//!     and UTF-8 boundary-safe streaming across chunk splits)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §4 Invariants #2–#4, §6 (structured
//!     `code`+`expected`+`found`+`location`+`fix_hint` diagnostics, zero secrets in errors)
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` [`ExecHostFileRunner`] trait replaces DSH's async
//!     `ExecHostRegistry.define` / `ExecHostRunner` and `AbortSignal` (`Option<&AtomicBool>` /
//!     `Option<Arc<AtomicBool>>`). Zero third-party dependencies (no `serde`/`zod`; Rust
//!     enum construction + op-tag matching enforce result schema fail-closed).
//!   - [`ExecHostFsError`] is a closed 3-variant enum (`Fs`, `SandboxUnavailable`, `Uncoded`)
//!     so `map_run_error`, `run_request`, `read_regular`, and `*_with_policy` preserve
//!     `SANDBOX_UNAVAILABLE` and uncoded runner defects losslessly; `impl FileSystem for
//!     ExecHostFileSystem` flattens non-`Fs` variants via [`ExecHostFsError::into_fs_error`]
//!     while preserving the original code/detail in `found` and `cause`.
//!   - [`LocalExecHostFileRunner`] (`own-design` in-process adapter) executes the 15-op
//!     protocol against [`LocalFileSystem`] and shared `local.rs` helpers so exec-host
//!     and local file rules cannot diverge while daemon/transport/registry remain deferred.
//!   - Sandbox enforcement is NOT implemented in this batch; `harness_exec::SandboxExecutionPolicy`
//!     placeholder is propagated verbatim on mutation runs and omitted on reads.

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use harness_exec::SandboxExecutionPolicy;
use harness_types::{ErrorCode, HarnessError};

use crate::fs_patch::PatchHunk;
use crate::local::{
    apply_literal_edit, apply_patch_hunks_checked, build_display_path, canonical_path_contains,
    check_write_target, entry_type_of, file_mode_bits, is_unfinished_utf8_sequence, normalize_lf,
    path_entry_type_of, path_to_file_url, probe_metadata, publish_atomic, read_diff_basis,
    read_for_edit, remove_regular_file, require_regular_file, resolve_path_no_home,
    restore_line_endings, stat_regular_file, version_after, version_of_metadata, LocalFileSystem,
    LocalFileSystemConfig, TEXT_NUL_SAMPLE_BYTES,
};
use crate::seam::{FileSystem, TextChunkStream};
use crate::types::{
    check_aborted, fs_error_from_io, is_absent_io_error, FsByteRange, FsDeleteOutcome, FsDirEntry,
    FsEditOutcome, FsEditRequest, FsEntryType, FsError, FsErrorCode, FsInfo, FsMoveOptions,
    FsMoveOutcome, FsMoveSourceFailure, FsMoveSourceRemoval, FsPathEntryType, FsPathInfo,
    FsResolveOptions, FsTarget, FsTargetKey, FsVersion, FsWriteBytesOutcome, FsWriteIntent,
    FsWriteOperation, FsWriteOutcome,
};

/// Seam code for a file effect denied by an execution host's sandbox
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:64`).
pub const SANDBOX_DENIED: &str = "SANDBOX_DENIED";

/// Seam code for a sandbox policy an execution host cannot enforce
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:70`).
pub const SANDBOX_UNAVAILABLE: &str = "SANDBOX_UNAVAILABLE";

/// Seam code emitted by an execution-host runner when remote function execution fails
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:106`).
pub const EXEC_HOST_RUN_FAILED: &str = "EXEC_HOST_RUN_FAILED";

/// Message framing margin reserved for non-payload fields
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:186`).
pub const EXEC_HOST_MESSAGE_MARGIN_BYTES: usize = 4096;

/// Upper bound on one `stream_text` `read_byte_range` pull (64 KiB)
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:214`).
pub const EXEC_HOST_STREAM_MAX_CHUNK_BYTES: usize = 64 * 1024;

/// Execution-host failure codes that prevent a reliable response to a request
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:115-118`).
pub const UNAVAILABLE_CODES: [&str; 6] = [
    "EXEC_HOST_UNREACHABLE",
    "EXEC_HOST_DISPOSED",
    "EXEC_HOST_OUTCOME_UNKNOWN",
    "EXEC_HOST_REQUEST_REFUSED",
    "EXEC_HOST_PROTOCOL_UNSUPPORTED",
    "EXEC_HOST_DAEMON_UPGRADE_REQUIRED",
];

/// Compute per-message text capacity in UTF-16 code units:
/// `floor((max_message_bytes - 4096) / 2)` with saturating subtraction so small values
/// (`<= 4096`) yield `0` cleanly without underflow or panic
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:184-186`).
pub const fn message_text_capacity(max_message_bytes: usize) -> usize {
    max_message_bytes.saturating_sub(EXEC_HOST_MESSAGE_MARGIN_BYTES) / 2
}

/// Returns `true` when `units` UTF-16 code units fit inside `max_message_bytes`:
/// `units * 2 + 4096 <= max_message_bytes` (overflow-safe; always `false` if
/// `max_message_bytes < 4096`)
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:256`).
pub const fn fits_message_text(units: u64, max_message_bytes: usize) -> bool {
    max_message_bytes >= EXEC_HOST_MESSAGE_MARGIN_BYTES
        && units <= message_text_capacity(max_message_bytes) as u64
}

/// Compute bounded `stream_text` chunk length:
/// `max(1, min(64 KiB, 2 * capacity))` without overflow or underflow
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:214`).
pub const fn stream_chunk_length(max_message_bytes: usize) -> usize {
    let two_cap = message_text_capacity(max_message_bytes).saturating_mul(2);
    let capped = if two_cap < EXEC_HOST_STREAM_MAX_CHUNK_BYTES {
        two_cap
    } else {
        EXEC_HOST_STREAM_MAX_CHUNK_BYTES
    };
    if capped < 1 {
        1
    } else {
        capped
    }
}

/// Compute bounded `read_bytes` limit: `min(max_bytes, 2 * capacity)` without overflow
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:215`).
pub const fn bounded_read_bytes_limit(max_bytes: usize, max_message_bytes: usize) -> usize {
    let two_cap = message_text_capacity(max_message_bytes).saturating_mul(2);
    if max_bytes < two_cap {
        max_bytes
    } else {
        two_cap
    }
}

/// Count UTF-16 code units in `s` (matching JS `string.length` used for connection sizing in
/// `upstream/dsh/packages/util/file-operations/src/index.ts:256,609,753,916`).
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Returns `true` if `code` is one of [`UNAVAILABLE_CODES`].
pub fn is_unavailable_code(code: &str) -> bool {
    UNAVAILABLE_CODES.contains(&code)
}

/// Branded identifier of one registered execution host
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:13,183`).
///
/// Must be non-empty and must not contain NUL (`\0`) because `targetKey` encodes
/// `"{handle}\0{realpath}"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ExecHostHandle(String);

impl ExecHostHandle {
    /// Validate and construct an [`ExecHostHandle`].
    pub fn new(handle: impl Into<String>) -> Result<Self, FsError> {
        let handle = handle.into();
        if handle.trim().is_empty() {
            return Err(FsError::new(
                FsErrorCode::IoError,
                "exec-host handle must be a non-empty string",
                "non-empty exec-host handle",
                "empty or whitespace-only handle",
                "harness-fs::exec_host::ExecHostHandle::new (dsh fs-exec-host/src/index.ts:183)",
                "pass a non-empty registered execution-host handle",
            ));
        }
        if handle.contains('\0') {
            return Err(FsError::new(
                FsErrorCode::IoError,
                "exec-host handle must not contain NUL bytes",
                "handle without NUL characters",
                "handle containing NUL byte",
                "harness-fs::exec_host::ExecHostHandle::new (dsh fs-exec-host/src/index.ts:186-195)",
                "remove NUL bytes from the execution-host handle",
            ));
        }
        Ok(Self(handle))
    }

    /// Borrow the underlying handle identifier.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ExecHostHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Connection framing limits exposed by an execution-host registry
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:163,174`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecHostLimits {
    /// Maximum serialized message size in bytes carried by one execution-host connection.
    pub max_message_bytes: usize,
}

impl ExecHostLimits {
    /// Create connection limits with an explicit `max_message_bytes` ceiling.
    pub const fn new(max_message_bytes: usize) -> Self {
        Self { max_message_bytes }
    }
}

/// Build the target key for `real` on `handle`: `"{handle}\0{real}"`
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:195`).
pub(crate) fn target_key_for_exec_host(handle: &ExecHostHandle, real: &str) -> FsTargetKey {
    FsTargetKey::new(format!("{}\0{real}", handle.as_str()))
}

/// Extract the execution-host realpath from a target's `target_key` (slice after the last
/// NUL byte, or the whole key if no NUL is present)
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:187`).
pub fn exec_host_path_of(target: &FsTarget) -> &str {
    let key = target.target_key.as_str();
    match key.rfind('\0') {
        Some(idx) => &key[idx + 1..],
        None => key,
    }
}

fn target_handle_prefix(target: &FsTarget) -> Option<&str> {
    let key = target.target_key.as_str();
    key.rfind('\0').map(|idx| &key[..idx])
}

/// Closed tag enumerating all 15 `fileOperation` requests/results
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:33-57`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileOperationOp {
    Resolve,
    Stat,
    List,
    Lstat,
    Read,
    ReadRegular,
    Text,
    Bytes,
    ByteRange,
    Write,
    Edit,
    Load,
    Store,
    Delete,
    Move,
}

impl FileOperationOp {
    /// Exact DSH `op` string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Stat => "stat",
            Self::List => "list",
            Self::Lstat => "lstat",
            Self::Read => "read",
            Self::ReadRegular => "readRegular",
            Self::Text => "text",
            Self::Bytes => "bytes",
            Self::ByteRange => "byteRange",
            Self::Write => "write",
            Self::Edit => "edit",
            Self::Load => "load",
            Self::Store => "store",
            Self::Delete => "delete",
            Self::Move => "move",
        }
    }
}

impl fmt::Display for FileOperationOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Wire file metadata returned by `stat`, `lstat`, `list`, and `readRegular`
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:31`,
/// `upstream/dsh/packages/util/file-operations/src/index.ts:155-160`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOperationInfo {
    pub version: String,
    pub entry_type: FsPathEntryType,
    pub size: u64,
    pub mode: u32,
}

impl FileOperationInfo {
    /// Convert link-following metadata into [`FsInfo`]
    /// (`upstream/dsh/packages/util/file-operations/src/index.ts:908`).
    pub fn to_fs_info(&self) -> FsInfo {
        let entry_type = match self.entry_type {
            FsPathEntryType::File => FsEntryType::File,
            FsPathEntryType::Directory => FsEntryType::Directory,
            FsPathEntryType::Symlink | FsPathEntryType::Other => FsEntryType::Other,
        };
        FsInfo {
            version: FsVersion::new(self.version.clone()),
            entry_type,
            size: Some(self.size),
        }
    }

    /// Convert non-following metadata into [`FsPathInfo`]
    /// (`upstream/dsh/packages/util/file-operations/src/index.ts:907`).
    pub fn to_fs_path_info(&self) -> FsPathInfo {
        FsPathInfo {
            version: FsVersion::new(self.version.clone()),
            entry_type: self.entry_type,
            size: Some(self.size),
        }
    }
}

/// One direct child returned by `FileOperationResult::List`
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOperationListEntry {
    pub name: String,
    pub display: String,
    pub real: String,
    pub info: Option<FileOperationInfo>,
}

/// Four-variant discriminated result of `FileOperationRequest::ReadRegular`
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:39-44`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOperationReadRegular {
    Absent {
        display: String,
        real: String,
    },
    NotFile {
        display: String,
        real: String,
        info: FileOperationInfo,
    },
    Stream {
        display: String,
        real: String,
        info: FileOperationInfo,
    },
    File {
        display: String,
        real: String,
        info: FileOperationInfo,
        content: String,
    },
}

/// Payload carried by `FileOperationRequest::Write`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:116`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOperationWriteContent {
    Text(String),
    Bytes(Vec<u8>),
}

impl FileOperationWriteContent {
    /// Raw UTF-8 or verbatim bytes for publication.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Text(text) => text.as_bytes(),
            Self::Bytes(bytes) => bytes.as_slice(),
        }
    }
}

/// Optional destination preflight check carried by `FileOperationRequest::Load` for `move`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:127`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileOperationLoadDestination {
    pub path: String,
    pub display: String,
    pub expected: Option<FsWriteIntent>,
}

/// All 15 `fileOperation` requests sent across the exec-host runner seam
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:81-151`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOperationRequest {
    Resolve {
        path: String,
        cwd: Option<String>,
    },
    Stat {
        path: String,
    },
    List {
        path: String,
        display: String,
    },
    Lstat {
        path: String,
        cwd: Option<String>,
    },
    Read {
        path: String,
        display: String,
    },
    ReadRegular {
        path: String,
        cwd: Option<String>,
        stream_min_size: Option<u64>,
    },
    Text {
        bytes: Vec<u8>,
        tail: Vec<u8>,
        offset: u64,
        final_chunk: bool,
        display: String,
    },
    Bytes {
        path: String,
        display: String,
        max_bytes: usize,
    },
    ByteRange {
        path: String,
        display: String,
        offset: u64,
        length: usize,
    },
    Write {
        path: String,
        display: String,
        content: FileOperationWriteContent,
        expected: Option<FsWriteIntent>,
        basis_max_bytes: usize,
    },
    Edit {
        path: String,
        display: String,
        edit: FsEditRequest,
        expected: Option<String>,
    },
    Load {
        path: String,
        display: String,
        verb: String,
        expected: Option<String>,
        destination: Option<FileOperationLoadDestination>,
    },
    Store {
        path: String,
        display: String,
        verb: String,
        content: String,
        crlf: bool,
        version: String,
    },
    Delete {
        path: String,
        display: String,
        expected: Option<String>,
        basis_max_bytes: usize,
    },
    Move {
        source: String,
        source_display: String,
        source_version: String,
        destination: String,
        destination_display: String,
        content: String,
        crlf: bool,
        expected: Option<FsWriteIntent>,
        basis_max_bytes: usize,
    },
}

impl FileOperationRequest {
    /// Return the closed [`FileOperationOp`] tag for this request.
    pub const fn op(&self) -> FileOperationOp {
        match self {
            Self::Resolve { .. } => FileOperationOp::Resolve,
            Self::Stat { .. } => FileOperationOp::Stat,
            Self::List { .. } => FileOperationOp::List,
            Self::Lstat { .. } => FileOperationOp::Lstat,
            Self::Read { .. } => FileOperationOp::Read,
            Self::ReadRegular { .. } => FileOperationOp::ReadRegular,
            Self::Text { .. } => FileOperationOp::Text,
            Self::Bytes { .. } => FileOperationOp::Bytes,
            Self::ByteRange { .. } => FileOperationOp::ByteRange,
            Self::Write { .. } => FileOperationOp::Write,
            Self::Edit { .. } => FileOperationOp::Edit,
            Self::Load { .. } => FileOperationOp::Load,
            Self::Store { .. } => FileOperationOp::Store,
            Self::Delete { .. } => FileOperationOp::Delete,
            Self::Move { .. } => FileOperationOp::Move,
        }
    }

    /// Return `(verb, display)` naming this request in diagnostics
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:76-93`).
    pub fn subject(&self) -> (&str, &str) {
        request_subject(self)
    }
}

/// Verb and display path naming `request` in diagnostics
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:76-93`).
pub fn request_subject(request: &FileOperationRequest) -> (&str, &str) {
    match request {
        FileOperationRequest::Resolve { path, .. } => ("resolve", path.as_str()),
        FileOperationRequest::Stat { path } => ("stat", path.as_str()),
        FileOperationRequest::Lstat { path, .. } => ("lstat", path.as_str()),
        FileOperationRequest::List { display, .. } => ("list", display.as_str()),
        FileOperationRequest::ReadRegular { path, .. } => ("read", path.as_str()),
        FileOperationRequest::Read { display, .. }
        | FileOperationRequest::Text { display, .. }
        | FileOperationRequest::Bytes { display, .. }
        | FileOperationRequest::ByteRange { display, .. } => ("read", display.as_str()),
        FileOperationRequest::Load { verb, display, .. }
        | FileOperationRequest::Store { verb, display, .. } => (verb.as_str(), display.as_str()),
        FileOperationRequest::Move { source_display, .. } => ("move", source_display.as_str()),
        FileOperationRequest::Write { display, .. } => ("write", display.as_str()),
        FileOperationRequest::Edit { display, .. } => ("edit", display.as_str()),
        FileOperationRequest::Delete { display, .. } => ("delete", display.as_str()),
    }
}

/// All 15 `fileOperation` results validated by Rust enum construction
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:31-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOperationResult {
    Resolve {
        display: String,
        real: String,
    },
    Stat(Option<FileOperationInfo>),
    List(Vec<FileOperationListEntry>),
    Lstat(Option<FileOperationInfo>),
    Read(String),
    ReadRegular(FileOperationReadRegular),
    Text {
        text: String,
        tail: Vec<u8>,
    },
    Bytes(Vec<u8>),
    ByteRange(Vec<u8>),
    Write {
        operation: FsWriteOperation,
        version: String,
        before: Option<String>,
    },
    Edit {
        version: String,
        before: String,
        after: String,
    },
    Load {
        content: String,
        crlf: bool,
        version: String,
    },
    Store {
        version: String,
    },
    Delete {
        before: Option<String>,
    },
    Move {
        operation: FsWriteOperation,
        version: String,
        before: Option<String>,
        source_failure: Option<FsMoveSourceFailure>,
    },
}

impl FileOperationResult {
    /// Return the closed [`FileOperationOp`] tag corresponding to this result variant.
    pub const fn op(&self) -> FileOperationOp {
        match self {
            Self::Resolve { .. } => FileOperationOp::Resolve,
            Self::Stat(_) => FileOperationOp::Stat,
            Self::List(_) => FileOperationOp::List,
            Self::Lstat(_) => FileOperationOp::Lstat,
            Self::Read(_) => FileOperationOp::Read,
            Self::ReadRegular(_) => FileOperationOp::ReadRegular,
            Self::Text { .. } => FileOperationOp::Text,
            Self::Bytes(_) => FileOperationOp::Bytes,
            Self::ByteRange(_) => FileOperationOp::ByteRange,
            Self::Write { .. } => FileOperationOp::Write,
            Self::Edit { .. } => FileOperationOp::Edit,
            Self::Load { .. } => FileOperationOp::Load,
            Self::Store { .. } => FileOperationOp::Store,
            Self::Delete { .. } => FileOperationOp::Delete,
            Self::Move { .. } => FileOperationOp::Move,
        }
    }
}

/// Options for [`ExecHostFileSystem::read_regular`]
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:876-879`).
#[derive(Debug, Clone, Default)]
pub struct ExecHostReadRegularOptions {
    pub cwd: Option<PathBuf>,
    pub abort: Option<Arc<AtomicBool>>,
    pub stream_min_size: Option<u64>,
}

impl ExecHostReadRegularOptions {
    /// Create options with an explicit `cwd` override.
    pub fn with_cwd(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: Some(cwd.into()),
            abort: None,
            stream_min_size: None,
        }
    }

    /// Attach a synchronous cancellation flag.
    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }

    /// Set the byte-size threshold at or above which `read_regular` returns
    /// [`RegularReadResult::Stream`] instead of reading the whole file.
    pub fn with_stream_min_size(mut self, stream_min_size: u64) -> Self {
        self.stream_min_size = Some(stream_min_size);
        self
    }
}

/// Outcome of a compound resolve, stat, and bounded UTF-8 read
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:861-864`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegularReadResult {
    Absent {
        target: FsTarget,
    },
    NotFile {
        target: FsTarget,
        info: FsInfo,
    },
    Stream {
        target: FsTarget,
        info: FsInfo,
    },
    File {
        target: FsTarget,
        info: FsInfo,
        content: String,
    },
}

/// Remote error payload attached to an `EXEC_HOST_RUN_FAILED` runner error
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:13,106-110`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecHostRemoteFailure {
    pub name: String,
    pub message: String,
    pub code: Option<String>,
}

/// Error returned by an [`ExecHostFileRunner`] invocation
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:99-118`).
///
/// Error fields MUST never contain API keys, tokens, passwords, or raw secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecHostRunError {
    /// Machine-readable error code (e.g. `EXEC_HOST_UNREACHABLE`, `EXEC_HOST_RUN_FAILED`,
    /// `SANDBOX_UNAVAILABLE`), or `None` for uncoded defects.
    pub code: Option<String>,
    /// Safe diagnostic message.
    pub message: String,
    /// Optional remote failure detail attached when `code == Some("EXEC_HOST_RUN_FAILED")`.
    pub remote: Option<ExecHostRemoteFailure>,
}

impl ExecHostRunError {
    /// Construct a coded runner/host failure (e.g. `EXEC_HOST_UNREACHABLE`).
    pub fn coded(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: Some(code.into()),
            message: message.into(),
            remote: None,
        }
    }

    /// Construct an uncoded runner/registry defect (no `code`).
    pub fn uncoded(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            remote: None,
        }
    }

    /// Construct a `SANDBOX_UNAVAILABLE` failure.
    pub fn sandbox_unavailable(message: impl Into<String>) -> Self {
        Self::coded(SANDBOX_UNAVAILABLE, message)
    }

    /// Construct an `EXEC_HOST_RUN_FAILED` error carrying a remote failure payload.
    pub fn run_failed(message: impl Into<String>, remote: ExecHostRemoteFailure) -> Self {
        Self {
            code: Some(EXEC_HOST_RUN_FAILED.to_owned()),
            message: message.into(),
            remote: Some(remote),
        }
    }

    /// Construct an `EXEC_HOST_RUN_FAILED` wrapping a remote `SANDBOX_DENIED` guard refusal.
    pub fn sandbox_denied(message: impl Into<String>) -> Self {
        let msg = message.into();
        Self::run_failed(
            msg.clone(),
            ExecHostRemoteFailure {
                name: "SandboxError".to_owned(),
                message: msg,
                code: Some(SANDBOX_DENIED.to_owned()),
            },
        )
    }

    /// Construct an `EXEC_HOST_RUN_FAILED` wrapping a remote [`FsError`].
    pub fn remote_fs_error(err: &FsError) -> Self {
        Self::run_failed(
            err.message.clone(),
            ExecHostRemoteFailure {
                name: "FsError".to_owned(),
                message: err.message.clone(),
                code: Some(err.code.as_str().to_owned()),
            },
        )
    }

    fn cause_summary(&self) -> String {
        match &self.code {
            Some(code) => format!("{code}: {}", self.message),
            None => format!("UNCODED: {}", self.message),
        }
    }
}

impl fmt::Display for ExecHostRunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.code {
            Some(code) => write!(f, "[{code}] {}", self.message),
            None => write!(f, "[UNCODED] {}", self.message),
        }
    }
}

impl std::error::Error for ExecHostRunError {}

/// Five-field structured diagnostic payload used for non-`FsError` exec-host failures
/// (`SANDBOX_UNAVAILABLE` and uncoded runner defects; AGENTS §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecHostDiagnostic {
    pub code: Option<String>,
    pub message: String,
    pub expected: String,
    pub found: String,
    pub location: String,
    pub fix_hint: String,
}

impl fmt::Display for ExecHostDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tag = self.code.as_deref().unwrap_or("UNCODED");
        write!(
            f,
            "[{tag}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

/// Closed error enum produced by [`map_run_error`] and [`ExecHostFileSystem`] native methods
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:99-112`, Blood `style.txt:36-46`).
///
/// Preserves the three distinct DSH error classes without swallowing uncoded defects or
/// overwriting `SANDBOX_UNAVAILABLE` with `FS_IO_ERROR`:
/// - [`Self::Fs`]: classified [`FsError`] (`FS_ABORTED`, `FS_SANDBOX_DENIED`, remote `FS_*`
///   passthrough, or `FS_IO_ERROR` wrapping unclassified coded failures).
/// - [`Self::SandboxUnavailable`]: exec host cannot enforce the requested sandbox policy;
///   preserves `code == Some("SANDBOX_UNAVAILABLE")`.
/// - [`Self::Uncoded`]: runner/registry defect carrying no error code; preserved verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecHostFsError {
    Fs(FsError),
    SandboxUnavailable(ExecHostDiagnostic),
    Uncoded(ExecHostDiagnostic),
}

impl ExecHostFsError {
    /// Return the machine-readable wire code string, or `None` for [`Self::Uncoded`].
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Fs(err) => Some(err.code.as_str()),
            Self::SandboxUnavailable(diag) => diag.code.as_deref(),
            Self::Uncoded(_) => None,
        }
    }

    /// Return the diagnostic message.
    pub fn message(&self) -> &str {
        match self {
            Self::Fs(err) => &err.message,
            Self::SandboxUnavailable(diag) | Self::Uncoded(diag) => &diag.message,
        }
    }

    /// Borrow the inner [`FsError`] when this error is [`Self::Fs`].
    pub fn as_fs_error(&self) -> Option<&FsError> {
        match self {
            Self::Fs(err) => Some(err),
            Self::SandboxUnavailable(_) | Self::Uncoded(_) => None,
        }
    }

    /// Returns `true` when this error is [`Self::SandboxUnavailable`].
    pub fn is_sandbox_unavailable(&self) -> bool {
        matches!(self, Self::SandboxUnavailable(_))
    }

    /// Returns `true` when this error is [`Self::Uncoded`].
    pub fn is_uncoded(&self) -> bool {
        matches!(self, Self::Uncoded(_))
    }

    /// Convert into [`FsError`] for the [`FileSystem`] trait seam.
    ///
    /// - [`Self::Fs`] passes through unchanged.
    /// - [`Self::SandboxUnavailable`] / [`Self::Uncoded`] become `FS_IO_ERROR` while
    ///   retaining their original code/detail in `found` and `cause` so no information is
    ///   silently dropped.
    pub fn into_fs_error(self) -> FsError {
        match self {
            Self::Fs(err) => err,
            Self::SandboxUnavailable(diag) => {
                let cause = format!("{SANDBOX_UNAVAILABLE}: {}", diag.message);
                FsError::new(
                    FsErrorCode::IoError,
                    diag.message,
                    diag.expected,
                    diag.found,
                    diag.location,
                    diag.fix_hint,
                )
                .with_cause(cause)
            }
            Self::Uncoded(diag) => {
                let cause = format!("UNCODED: {}", diag.message);
                FsError::new(
                    FsErrorCode::IoError,
                    diag.message,
                    diag.expected,
                    diag.found,
                    diag.location,
                    diag.fix_hint,
                )
                .with_cause(cause)
            }
        }
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        match self {
            Self::Fs(err) => err.to_harness_error(),
            Self::SandboxUnavailable(diag) => HarnessError::new(
                ErrorCode::CapabilityDenied,
                diag.expected.clone(),
                format!("[{SANDBOX_UNAVAILABLE}] {}: {}", diag.message, diag.found),
                diag.location.clone(),
                diag.fix_hint.clone(),
            ),
            Self::Uncoded(diag) => HarnessError::new(
                ErrorCode::EffectFailed,
                diag.expected.clone(),
                format!("[UNCODED] {}: {}", diag.message, diag.found),
                diag.location.clone(),
                diag.fix_hint.clone(),
            ),
        }
    }
}

impl From<FsError> for ExecHostFsError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl fmt::Display for ExecHostFsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fs(err) => fmt::Display::fmt(err, f),
            Self::SandboxUnavailable(diag) | Self::Uncoded(diag) => fmt::Display::fmt(diag, f),
        }
    }
}

impl std::error::Error for ExecHostFsError {}

/// Classify a runner failure into [`ExecHostFsError`], matching DSH `runError`
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:99-112`):
/// 1. If `aborted == true` -> `FS_ABORTED` (`"{verb} aborted"`), taking precedence over any
///    runner error.
/// 2. If `error.code` is `None` -> [`ExecHostFsError::Uncoded`] (preserved without swallowing).
/// 3. If `error.code == Some("SANDBOX_UNAVAILABLE")` -> [`ExecHostFsError::SandboxUnavailable`]
///    preserving `SANDBOX_UNAVAILABLE` code verbatim.
/// 4. If `error.code == Some("EXEC_HOST_RUN_FAILED")`:
///    - remote `code == Some("SANDBOX_DENIED")` -> `FS_SANDBOX_DENIED` with remote message.
///    - remote `code` in `FS_ERROR_CODES` -> passthrough that [`FsErrorCode`] with remote message.
/// 5. Any other coded error -> `FS_IO_ERROR` with `"cannot {verb} \"{display}\": {error.message}"`
///    and `cause` carrying `"{code}: {error.message}"` so [`ExecHostFiles::unavailable_message`]
///    can inspect single-level wrapped availability failures.
pub fn map_run_error(
    error: &ExecHostRunError,
    request: &FileOperationRequest,
    aborted: bool,
) -> ExecHostFsError {
    let (verb, display) = request_subject(request);
    if aborted {
        return ExecHostFsError::Fs(
            FsError::new(
                FsErrorCode::Aborted,
                format!("{verb} aborted"),
                "unaborted exec-host file operation",
                format!("operation aborted during {verb} on \"{display}\""),
                "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:101)",
                "retry without cancellation if the operation is still desired",
            )
            .with_cause(error.cause_summary()),
        );
    }

    let Some(code) = error.code.as_deref() else {
        return ExecHostFsError::Uncoded(ExecHostDiagnostic {
            code: None,
            message: error.message.clone(),
            expected: format!("coded exec-host or filesystem result for {verb} \"{display}\""),
            found: format!("uncoded runner failure: {}", error.message),
            location: "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:103)"
                .to_owned(),
            fix_hint: "inspect the exec-host runner or registry implementation for an uncaught defect"
                .to_owned(),
        });
    };

    if code == SANDBOX_UNAVAILABLE {
        return ExecHostFsError::SandboxUnavailable(ExecHostDiagnostic {
            code: Some(SANDBOX_UNAVAILABLE.to_owned()),
            message: error.message.clone(),
            expected: "execution host capable of enforcing requested sandbox policy".to_owned(),
            found: format!("{SANDBOX_UNAVAILABLE}: {}", error.message),
            location: "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:106)"
                .to_owned(),
            fix_hint: "choose a supported sandbox mode or an execution host with sandbox enforcement"
                .to_owned(),
        });
    }

    if code == EXEC_HOST_RUN_FAILED {
        if let Some(remote) = &error.remote {
            if remote.code.as_deref() == Some(SANDBOX_DENIED) {
                return ExecHostFsError::Fs(
                    FsError::new(
                        FsErrorCode::SandboxDenied,
                        remote.message.clone(),
                        format!("mutation permitted by execution-host sandbox for {verb} \"{display}\""),
                        format!("remote {SANDBOX_DENIED} ({})", remote.name),
                        "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:108)",
                        "stay within the execution host's writable sandbox roots or adjust policy",
                    )
                    .with_cause(error.cause_summary()),
                );
            }
            if let Some(fs_code) = remote.code.as_deref().and_then(FsErrorCode::from_code_str) {
                return ExecHostFsError::Fs(
                    FsError::new(
                        fs_code,
                        remote.message.clone(),
                        format!("successful exec-host {verb} on \"{display}\""),
                        format!("remote {} ({})", fs_code.as_str(), remote.name),
                        "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:109-110)",
                        "handle the reported filesystem error on the execution host before retrying",
                    )
                    .with_cause(error.cause_summary()),
                );
            }
        }
    }

    ExecHostFsError::Fs(
        FsError::new(
            FsErrorCode::IoError,
            format!("cannot {verb} \"{display}\": {}", error.message),
            format!("successful exec-host {verb} operation"),
            format!("exec-host failure {code}: {}", error.message),
            "harness-fs::exec_host::map_run_error (dsh fs-exec-host/src/index.ts:111)",
            "check execution-host connectivity and remote error details",
        )
        .with_cause(error.cause_summary()),
    )
}

/// Borrowed error wrapper accepted by [`ExecHostFiles::unavailable_message`].
#[derive(Debug, Clone, Copy)]
pub enum ExecHostErrorRef<'a> {
    Run(&'a ExecHostRunError),
    Fs(&'a FsError),
    Exec(&'a ExecHostFsError),
}

impl<'a> From<&'a ExecHostRunError> for ExecHostErrorRef<'a> {
    fn from(value: &'a ExecHostRunError) -> Self {
        Self::Run(value)
    }
}

impl<'a> From<&'a FsError> for ExecHostErrorRef<'a> {
    fn from(value: &'a FsError) -> Self {
        Self::Fs(value)
    }
}

impl<'a> From<&'a ExecHostFsError> for ExecHostErrorRef<'a> {
    fn from(value: &'a ExecHostFsError) -> Self {
        Self::Exec(value)
    }
}

fn cause_has_unavailable_code(cause: &str) -> bool {
    let trimmed = cause.trim();
    let head = trimmed
        .split_once(':')
        .map(|(code, _)| code.trim())
        .unwrap_or(trimmed);
    is_unavailable_code(head)
}

/// Per-run options passed into [`ExecHostFileRunner::run`]
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:192`).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecHostRunOptions<'a> {
    /// Optional synchronous cancellation flag (`own-design` replacement for `AbortSignal`).
    pub abort: Option<&'a AtomicBool>,
    /// Per-mutation sandbox execution policy placeholder (`None` for all reads and unconfined
    /// mutations).
    pub sandbox: Option<&'a SandboxExecutionPolicy>,
}

/// Synchronous runner seam executing one [`FileOperationRequest`] against a registered
/// execution host (`own-design` replacing `ExecHostRegistry.define` / `ExecHostRunner` in
/// `upstream/dsh/packages/fs/fs-exec-host/src/index.ts:163-175`).
///
/// Constructing [`ExecHostFiles`] around a runner contacts no execution host.
pub trait ExecHostFileRunner: Send + Sync {
    /// Message framing limits advertised by the execution-host registry.
    fn limits(&self) -> ExecHostLimits;

    /// Execute one file operation request on `handle`.
    fn run(
        &self,
        handle: &ExecHostHandle,
        request: &FileOperationRequest,
        options: ExecHostRunOptions<'_>,
    ) -> Result<FileOperationResult, ExecHostRunError>;
}

/// Factory for execution-host filesystem operations over one runner/registry
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:143-222`).
///
/// Constructing [`ExecHostFiles`] stores the runner and its limits once and contacts no
/// execution host.
#[derive(Clone)]
pub struct ExecHostFiles {
    runner: Arc<dyn ExecHostFileRunner>,
    max_message_bytes: usize,
}

impl ExecHostFiles {
    /// Create an [`ExecHostFiles`] router over `runner` without contacting any exec host
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:163-175`).
    pub fn new(runner: Arc<dyn ExecHostFileRunner>) -> Self {
        let max_message_bytes = runner.limits().max_message_bytes;
        Self {
            runner,
            max_message_bytes,
        }
    }

    /// Return the connection limits captured at construction.
    pub fn limits(&self) -> ExecHostLimits {
        ExecHostLimits::new(self.max_message_bytes)
    }

    /// Recognize execution-host availability failures, including ones wrapped one level deep
    /// as `cause` on [`FsError`]
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:148-156`).
    ///
    /// Returns the outer error's message when the host is unavailable, or `None` for an
    /// operation failure, `SANDBOX_UNAVAILABLE`, or uncoded defect.
    pub fn unavailable_message<'a>(error: impl Into<ExecHostErrorRef<'a>>) -> Option<&'a str> {
        match error.into() {
            ExecHostErrorRef::Run(run_err) => {
                if run_err.code.as_deref().is_some_and(is_unavailable_code) {
                    Some(run_err.message.as_str())
                } else {
                    None
                }
            }
            ExecHostErrorRef::Fs(fs_err) => {
                if fs_err
                    .cause
                    .as_deref()
                    .is_some_and(cause_has_unavailable_code)
                {
                    Some(fs_err.message.as_str())
                } else {
                    None
                }
            }
            ExecHostErrorRef::Exec(exec_err) => match exec_err {
                ExecHostFsError::Fs(fs_err) => Self::unavailable_message(fs_err),
                ExecHostFsError::SandboxUnavailable(_) | ExecHostFsError::Uncoded(_) => None,
            },
        }
    }

    /// Return filesystem operations bound to `handle`
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:183-221`).
    ///
    /// Targets produced by the returned [`ExecHostFileSystem`] key on
    /// `"{handle}\0{realpath}"`, so targets of different exec hosts and of the local
    /// filesystem never share a key.
    pub fn files(&self, handle: ExecHostHandle) -> ExecHostFileSystem {
        ExecHostFileSystem {
            runner: Arc::clone(&self.runner),
            handle,
            max_message_bytes: self.max_message_bytes,
        }
    }
}

/// Alias matching DSH's `ExecHostFileOperations` type name
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:25-29`).
pub type ExecHostFileOperations = ExecHostFileSystem;

/// Filesystem routing handle for one registered execution host
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:183-221`).
///
/// Implements [`FileSystem`] (leaving `watch` on the seam default `FS_IO_ERROR` and
/// `process_path_from_host_path` on `None`) and exposes per-mutation `*_with_policy`
/// methods plus compound [`Self::read_regular`].
#[derive(Clone)]
pub struct ExecHostFileSystem {
    runner: Arc<dyn ExecHostFileRunner>,
    handle: ExecHostHandle,
    max_message_bytes: usize,
}

impl ExecHostFileSystem {
    /// Borrow the execution-host handle this instance routes to.
    pub fn handle(&self) -> &ExecHostHandle {
        &self.handle
    }

    /// Connection `max_message_bytes` limit governing reads, streams, and diff bases.
    pub const fn max_message_bytes(&self) -> usize {
        self.max_message_bytes
    }

    /// Per-message text capacity in UTF-16 code units:
    /// `floor((max_message_bytes - 4096) / 2)`.
    pub const fn capacity(&self) -> usize {
        message_text_capacity(self.max_message_bytes)
    }

    fn target_of(&self, display: String, real: String) -> FsTarget {
        FsTarget {
            target_key: target_key_for_exec_host(&self.handle, &real),
            display_path: display,
        }
    }

    /// Dispatch one [`FileOperationRequest`] through the underlying runner, validating that
    /// the returned [`FileOperationResult`] variant matches `request.op()` fail-closed
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:31-57,189-196`).
    pub fn run_request(
        &self,
        request: &FileOperationRequest,
        sandbox: Option<&SandboxExecutionPolicy>,
        abort: Option<&AtomicBool>,
    ) -> Result<FileOperationResult, ExecHostFsError> {
        let (verb, display) = request_subject(request);
        check_aborted(abort, verb)?;

        let result = self
            .runner
            .run(&self.handle, request, ExecHostRunOptions { abort, sandbox })
            .map_err(|err| {
                let aborted = abort.is_some_and(|flag| flag.load(Ordering::SeqCst));
                map_run_error(&err, request, aborted)
            })?;

        if result.op() != request.op() {
            return Err(ExecHostFsError::Fs(FsError::new(
                FsErrorCode::IoError,
                format!(
                    "cannot {verb} \"{display}\": exec-host returned mismatched result variant"
                ),
                format!("FileOperationResult::{}", request.op().as_str()),
                format!("FileOperationResult::{}", result.op().as_str()),
                "harness-fs::exec_host::ExecHostFileSystem::run_request (dsh fs-exec-host/src/index.ts:31-57)",
                "ensure the execution-host runner returns the result variant matching request.op()",
            )));
        }

        Ok(result)
    }

    fn apply_hunks_bounded(
        &self,
        target: &FsTarget,
        content: &str,
        hunks: &[PatchHunk],
    ) -> Result<String, FsError> {
        let after = apply_patch_hunks_checked(&target.display_path, content, hunks)?;
        let total_units = utf16_len(content).saturating_add(utf16_len(&after)) as u64;
        if !fits_message_text(total_units, self.max_message_bytes) {
            return Err(too_large_error("patch", &target.display_path));
        }
        Ok(after)
    }

    /// Compound resolve, stat, and bounded UTF-8 read in one operation
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:29,39-44`,
    /// `upstream/dsh/packages/util/file-operations/src/index.ts:936-949`).
    ///
    /// Carries no sandbox policy.
    pub fn read_regular(
        &self,
        path: &str,
        opts: &ExecHostReadRegularOptions,
    ) -> Result<RegularReadResult, ExecHostFsError> {
        let abort = opts.abort.as_deref();
        check_aborted(abort, "read")?;
        let req = FileOperationRequest::ReadRegular {
            path: path.to_owned(),
            cwd: opts.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
            stream_min_size: opts.stream_min_size,
        };
        let res = self.run_request(&req, None, abort)?;
        check_aborted(abort, "read")?;
        match res {
            FileOperationResult::ReadRegular(outcome) => match outcome {
                FileOperationReadRegular::Absent { display, real } => {
                    Ok(RegularReadResult::Absent {
                        target: self.target_of(display, real),
                    })
                }
                FileOperationReadRegular::NotFile {
                    display,
                    real,
                    info,
                } => Ok(RegularReadResult::NotFile {
                    target: self.target_of(display, real),
                    info: info.to_fs_info(),
                }),
                FileOperationReadRegular::Stream {
                    display,
                    real,
                    info,
                } => Ok(RegularReadResult::Stream {
                    target: self.target_of(display, real),
                    info: info.to_fs_info(),
                }),
                FileOperationReadRegular::File {
                    display,
                    real,
                    info,
                    content,
                } => {
                    if !fits_message_text(utf16_len(&content) as u64, self.max_message_bytes) {
                        return Err(ExecHostFsError::Fs(too_large_error("read", &display)));
                    }
                    Ok(RegularReadResult::File {
                        target: self.target_of(display, real),
                        info: info.to_fs_info(),
                        content,
                    })
                }
            },
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Stream UTF-8 text lazily via bounded `read_byte_range` pulls with a live shared
    /// `Arc<AtomicBool>` abort flag (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:120-141,214`).
    ///
    /// Calling `stream_text_with_abort` does not issue any runner request until the first
    /// `Iterator::next()` pull; stopping iteration stops further requests.
    pub fn stream_text_with_abort(
        &self,
        target: &FsTarget,
        abort: Option<Arc<AtomicBool>>,
    ) -> Result<TextChunkStream, FsError> {
        let chunk_len = stream_chunk_length(self.max_message_bytes);
        Ok(Box::new(ExecHostStreamTextIter {
            fs: self.clone(),
            target: target.clone(),
            chunk_len,
            abort,
            offset: 0,
            tail: Vec::with_capacity(4),
            bom_checked: false,
            finished: false,
        }))
    }

    /// Write UTF-8 text carrying an optional per-mutation [`SandboxExecutionPolicy`]
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:204-205`).
    pub fn write_text_with_policy(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsWriteOutcome, ExecHostFsError> {
        let req = FileOperationRequest::Write {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            content: FileOperationWriteContent::Text(content.to_owned()),
            expected: expected.cloned(),
            basis_max_bytes: self.capacity(),
        };
        let res = self.run_request(&req, sandbox_policy, abort)?;
        match res {
            FileOperationResult::Write {
                operation,
                version,
                before,
            } => Ok(FsWriteOutcome {
                operation,
                version: FsVersion::new(version),
                before,
                after: normalize_lf(content),
            }),
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Write raw bytes carrying an optional per-mutation [`SandboxExecutionPolicy`]
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:206-207`).
    pub fn write_bytes_with_policy(
        &self,
        target: &FsTarget,
        data: &[u8],
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsWriteBytesOutcome, ExecHostFsError> {
        let req = FileOperationRequest::Write {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            content: FileOperationWriteContent::Bytes(data.to_vec()),
            expected: expected.cloned(),
            basis_max_bytes: 0,
        };
        let res = self.run_request(&req, sandbox_policy, abort)?;
        match res {
            FileOperationResult::Write {
                operation, version, ..
            } => Ok(FsWriteBytesOutcome {
                operation,
                version: FsVersion::new(version),
            }),
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Apply a literal text edit carrying an optional per-mutation [`SandboxExecutionPolicy`]
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:208`).
    pub fn edit_text_with_policy(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsEditOutcome, ExecHostFsError> {
        let req = FileOperationRequest::Edit {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            edit: edit.clone(),
            expected: expected.map(|v| v.as_str().to_owned()),
        };
        let res = self.run_request(&req, sandbox_policy, abort)?;
        match res {
            FileOperationResult::Edit {
                version,
                before,
                after,
            } => Ok(FsEditOutcome {
                version: FsVersion::new(version),
                before,
                after,
            }),
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Apply parsed patch hunks via `load` -> in-process `apply_hunks` -> `store`, carrying
    /// `sandbox_policy` on both runs (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:209-210`,
    /// `upstream/dsh/packages/util/file-operations/src/index.ts:975-982`).
    pub fn patch_text_with_policy(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsEditOutcome, ExecHostFsError> {
        let path = exec_host_path_of(target).to_owned();
        let load_req = FileOperationRequest::Load {
            path: path.clone(),
            display: target.display_path.clone(),
            verb: "patch".to_owned(),
            expected: expected.map(|v| v.as_str().to_owned()),
            destination: None,
        };
        let (loaded_content, crlf, loaded_version) =
            match self.run_request(&load_req, sandbox_policy, abort)? {
                FileOperationResult::Load {
                    content,
                    crlf,
                    version,
                } => (content, crlf, version),
                _ => unreachable!("run_request verified op match"),
            };

        let after = self.apply_hunks_bounded(target, &loaded_content, hunks)?;

        let store_req = FileOperationRequest::Store {
            path,
            display: target.display_path.clone(),
            verb: "patch".to_owned(),
            content: after.clone(),
            crlf,
            version: loaded_version,
        };
        let stored_version = match self.run_request(&store_req, sandbox_policy, abort)? {
            FileOperationResult::Store { version } => version,
            _ => unreachable!("run_request verified op match"),
        };

        Ok(FsEditOutcome {
            version: FsVersion::new(stored_version),
            before: loaded_content,
            after,
        })
    }

    /// Delete a regular file carrying an optional per-mutation [`SandboxExecutionPolicy`]
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:211`).
    pub fn delete_file_with_policy(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsDeleteOutcome, ExecHostFsError> {
        let req = FileOperationRequest::Delete {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            expected: expected.map(|v| v.as_str().to_owned()),
            basis_max_bytes: self.capacity(),
        };
        let res = self.run_request(&req, sandbox_policy, abort)?;
        match res {
            FileOperationResult::Delete { before } => Ok(FsDeleteOutcome { before }),
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Move a file (with optional patch hunks) via `load` -> in-process `apply_hunks` -> `move`,
    /// carrying `sandbox_policy` on both runs
    /// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:212-213`,
    /// `upstream/dsh/packages/util/file-operations/src/index.ts:986-1010`).
    pub fn move_file_with_policy(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
        sandbox_policy: Option<&SandboxExecutionPolicy>,
    ) -> Result<FsMoveOutcome, ExecHostFsError> {
        if source.target_key == destination.target_key {
            return Err(ExecHostFsError::Fs(FsError::new(
                FsErrorCode::SameTarget,
                format!("cannot move \"{}\" to itself", source.display_path),
                "distinct source and destination targets",
                format!("both resolve to \"{}\"", source.display_path),
                "harness-fs::exec_host::ExecHostFileSystem::move_file_with_policy (dsh util/file-operations/src/index.ts:987)",
                "choose a different destination path",
            )));
        }

        let src_path = exec_host_path_of(source).to_owned();
        let dst_path = exec_host_path_of(destination).to_owned();
        let load_req = FileOperationRequest::Load {
            path: src_path.clone(),
            display: source.display_path.clone(),
            verb: "move".to_owned(),
            expected: options
                .expected_source
                .as_ref()
                .map(|v| v.as_str().to_owned()),
            destination: Some(FileOperationLoadDestination {
                path: dst_path.clone(),
                display: destination.display_path.clone(),
                expected: options.expected_destination.clone(),
            }),
        };
        let (loaded_content, crlf, loaded_version) =
            match self.run_request(&load_req, sandbox_policy, abort)? {
                FileOperationResult::Load {
                    content,
                    crlf,
                    version,
                } => (content, crlf, version),
                _ => unreachable!("run_request verified op match"),
            };

        let after = match options.hunks.as_deref() {
            Some(hunks) => self.apply_hunks_bounded(source, &loaded_content, hunks)?,
            None => loaded_content.clone(),
        };

        let capacity = self.capacity();
        let move_req = FileOperationRequest::Move {
            source: src_path,
            source_display: source.display_path.clone(),
            source_version: loaded_version,
            destination: dst_path,
            destination_display: destination.display_path.clone(),
            content: after.clone(),
            crlf,
            expected: options.expected_destination.clone(),
            basis_max_bytes: capacity,
        };
        let (operation, version, before, source_failure) =
            match self.run_request(&move_req, sandbox_policy, abort)? {
                FileOperationResult::Move {
                    operation,
                    version,
                    before,
                    source_failure,
                } => (operation, version, before, source_failure),
                _ => unreachable!("run_request verified op match"),
            };

        let source_before = if loaded_content.len() < capacity {
            Some(loaded_content)
        } else {
            None
        };
        let source_removal = match source_failure {
            None => FsMoveSourceRemoval::Deleted,
            Some(failure) => FsMoveSourceRemoval::Retained(failure),
        };

        Ok(FsMoveOutcome {
            source_before,
            destination: FsWriteOutcome {
                operation,
                version: FsVersion::new(version),
                before,
                after,
            },
            source_removal,
        })
    }
}

impl FileSystem for ExecHostFileSystem {
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError> {
        let abort = opts.abort.as_deref();
        check_aborted(abort, "resolve")?;
        let req = FileOperationRequest::Resolve {
            path: path.to_owned(),
            cwd: opts.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        check_aborted(abort, "resolve")?;
        match res {
            FileOperationResult::Resolve { display, real } => Ok(self.target_of(display, real)),
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn process_path(&self, target: &FsTarget) -> String {
        exec_host_path_of(target).to_owned()
    }

    fn file_url(&self, target: &FsTarget) -> String {
        path_to_file_url(exec_host_path_of(target))
    }

    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool {
        target_handle_prefix(parent) == Some(self.handle.as_str())
            && target_handle_prefix(child) == Some(self.handle.as_str())
            && canonical_path_contains(exec_host_path_of(parent), exec_host_path_of(child))
    }

    fn stat(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Option<FsInfo>, FsError> {
        check_aborted(abort, "stat")?;
        let req = FileOperationRequest::Stat {
            path: exec_host_path_of(target).to_owned(),
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        check_aborted(abort, "stat")?;
        match res {
            FileOperationResult::Stat(info) => Ok(info.map(|i| i.to_fs_info())),
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError> {
        let abort = opts.abort.as_deref();
        check_aborted(abort, "lstat")?;
        let req = FileOperationRequest::Lstat {
            path: path.to_owned(),
            cwd: opts.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        check_aborted(abort, "lstat")?;
        match res {
            FileOperationResult::Lstat(info) => Ok(info.map(|i| i.to_fs_path_info())),
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError> {
        let req = FileOperationRequest::Read {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        match res {
            FileOperationResult::Read(text) => {
                if !fits_message_text(utf16_len(&text) as u64, self.max_message_bytes) {
                    return Err(too_large_error("read", &target.display_path));
                }
                Ok(text)
            }
            _ => unreachable!("run_request verified op match"),
        }
    }

    /// Stream the regular UTF-8 text file lazily via bounded `read_byte_range` pulls.
    ///
    /// **Abort snapshot semantics**: because [`FileSystem::stream_text`] borrows
    /// `Option<&AtomicBool>`, this method snapshots `abort` once when constructing the
    /// boxed [`TextChunkStream`] (catching pre-existing aborts only). For live mid-stream
    /// cancellation checked before every remote `read_byte_range` pull, call
    /// [`ExecHostFileSystem::stream_text_with_abort`] with a shared `Arc<AtomicBool>`.
    fn stream_text(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<TextChunkStream, FsError> {
        let abort_arc = abort.map(|flag| Arc::new(AtomicBool::new(flag.load(Ordering::SeqCst))));
        self.stream_text_with_abort(target, abort_arc)
    }

    fn read_bytes(
        &self,
        target: &FsTarget,
        max_bytes: usize,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        let bounded = bounded_read_bytes_limit(max_bytes, self.max_message_bytes);
        let req = FileOperationRequest::Bytes {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            max_bytes: bounded,
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        match res {
            FileOperationResult::Bytes(bytes) => {
                if bytes.len() > bounded {
                    return Err(FsError::new(
                        FsErrorCode::TooLarge,
                        format!(
                            "cannot read \"{}\": {} bytes exceeds the {bounded}-byte limit",
                            target.display_path,
                            bytes.len()
                        ),
                        format!("byte payload <= {bounded} bytes"),
                        format!("{} bytes returned by runner", bytes.len()),
                        "harness-fs::exec_host::ExecHostFileSystem::read_bytes (dsh fs-exec-host/src/index.ts:215)",
                        "use read_byte_range or raise max_message_bytes",
                    ));
                }
                Ok(bytes)
            }
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn read_byte_range(
        &self,
        target: &FsTarget,
        range: FsByteRange,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError> {
        let req = FileOperationRequest::ByteRange {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
            offset: range.offset,
            length: range.length,
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        match res {
            FileOperationResult::ByteRange(bytes) => {
                if bytes.len() > range.length {
                    return Err(FsError::new(
                        FsErrorCode::TooLarge,
                        format!(
                            "cannot read \"{}\": {} bytes exceeds the {}-byte requested range",
                            target.display_path,
                            bytes.len(),
                            range.length
                        ),
                        format!("byte range payload <= {} bytes", range.length),
                        format!("{} bytes returned by runner", bytes.len()),
                        "harness-fs::exec_host::ExecHostFileSystem::read_byte_range (dsh fs-exec-host/src/index.ts:216)",
                        "ensure the execution-host runner obeys range.length or request a smaller range",
                    ));
                }
                Ok(bytes)
            }
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn list_dir(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<FsDirEntry>, FsError> {
        let req = FileOperationRequest::List {
            path: exec_host_path_of(target).to_owned(),
            display: target.display_path.clone(),
        };
        let res = self
            .run_request(&req, None, abort)
            .map_err(ExecHostFsError::into_fs_error)?;
        match res {
            FileOperationResult::List(entries) => Ok(entries
                .into_iter()
                .map(|entry| {
                    let (entry_type, version, size) = match entry.info {
                        Some(info) => {
                            let fs_info = info.to_fs_info();
                            let file_size = if fs_info.entry_type == FsEntryType::File {
                                fs_info.size
                            } else {
                                None
                            };
                            (fs_info.entry_type, Some(fs_info.version), file_size)
                        }
                        None => (FsEntryType::Other, None, None),
                    };
                    FsDirEntry {
                        name: entry.name,
                        entry_type,
                        target: self.target_of(entry.display, entry.real),
                        version,
                        size,
                    }
                })
                .collect()),
            _ => unreachable!("run_request verified op match"),
        }
    }

    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError> {
        self.write_text_with_policy(target, content, expected, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }

    fn write_bytes(
        &self,
        target: &FsTarget,
        data: &[u8],
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteBytesOutcome, FsError> {
        self.write_bytes_with_policy(target, data, expected, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }

    fn edit_text(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.edit_text_with_policy(target, edit, expected, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }

    fn delete_file(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsDeleteOutcome, FsError> {
        self.delete_file_with_policy(target, expected, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }

    fn move_file(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
    ) -> Result<FsMoveOutcome, FsError> {
        self.move_file_with_policy(source, destination, options, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }

    fn patch_text(
        &self,
        target: &FsTarget,
        hunks: &[PatchHunk],
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        self.patch_text_with_policy(target, hunks, expected, abort, None)
            .map_err(ExecHostFsError::into_fs_error)
    }
}

/// Lazy bounded-range UTF-8 chunk stream for [`ExecHostFileSystem::stream_text`]
/// (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:120-141`).
struct ExecHostStreamTextIter {
    fs: ExecHostFileSystem,
    target: FsTarget,
    chunk_len: usize,
    abort: Option<Arc<AtomicBool>>,
    offset: u64,
    tail: Vec<u8>,
    bom_checked: bool,
    finished: bool,
}

impl Iterator for ExecHostStreamTextIter {
    type Item = Result<String, FsError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        let bytes = match self.fs.read_byte_range(
            &self.target,
            FsByteRange {
                offset: self.offset,
                length: self.chunk_len,
            },
            self.abort.as_deref(),
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.finished = true;
                return Some(Err(err));
            }
        };

        // Match the leading 8192-byte binary NUL sample used by whole-file reads
        // (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:126-129`).
        let sample_len = if self.offset < TEXT_NUL_SAMPLE_BYTES as u64 {
            let remaining = (TEXT_NUL_SAMPLE_BYTES as u64 - self.offset) as usize;
            bytes.len().min(remaining)
        } else {
            0
        };
        if bytes[..sample_len].contains(&0) {
            self.finished = true;
            return Some(Err(FsError::new(
                FsErrorCode::NotText,
                format!("cannot read \"{}\": binary file", self.target.display_path),
                "UTF-8 text without NUL bytes in leading 8192-byte sample",
                "NUL byte detected in leading sample",
                "harness-fs::exec_host::ExecHostStreamTextIter::next (dsh fs-exec-host/src/index.ts:127-129)",
                "use read_bytes for binary files",
            )));
        }

        let is_final = bytes.len() < self.chunk_len;
        self.offset = self.offset.saturating_add(bytes.len() as u64);

        let mut joined = Vec::with_capacity(self.tail.len() + bytes.len());
        joined.extend_from_slice(&self.tail);
        joined.extend_from_slice(&bytes);

        let decoded = if is_final {
            self.finished = true;
            self.tail.clear();
            match std::str::from_utf8(&joined) {
                Ok(text) => text.to_owned(),
                Err(err) => {
                    return Some(Err(FsError::new(
                        FsErrorCode::NotText,
                        format!(
                            "cannot read \"{}\": invalid UTF-8 text",
                            self.target.display_path
                        ),
                        "valid complete UTF-8 byte sequence at end of stream",
                        format!("invalid or unfinished UTF-8 at byte {}", err.valid_up_to()),
                        "harness-fs::exec_host::ExecHostStreamTextIter::next (dsh fs-exec-host/src/index.ts:133-137)",
                        "use read_bytes for non-UTF-8 files",
                    )
                    .with_cause(err.to_string())));
                }
            }
        } else {
            match std::str::from_utf8(&joined) {
                Ok(text) => {
                    self.tail.clear();
                    text.to_owned()
                }
                Err(err) if err.error_len().is_none() => {
                    let split = err.valid_up_to();
                    // `joined[..split]` is guaranteed valid UTF-8 by `Utf8Error::valid_up_to`.
                    let prefix = std::str::from_utf8(&joined[..split])
                        .expect("valid_up_to guarantees valid UTF-8 prefix")
                        .to_owned();
                    self.tail.clear();
                    self.tail.extend_from_slice(&joined[split..]);
                    prefix
                }
                Err(err) => {
                    self.finished = true;
                    self.tail.clear();
                    return Some(Err(FsError::new(
                        FsErrorCode::NotText,
                        format!(
                            "cannot read \"{}\": invalid UTF-8 text",
                            self.target.display_path
                        ),
                        "valid UTF-8 byte sequence",
                        format!("invalid UTF-8 at byte {}", err.valid_up_to()),
                        "harness-fs::exec_host::ExecHostStreamTextIter::next (dsh fs-exec-host/src/index.ts:133-137)",
                        "use read_bytes for non-UTF-8 files",
                    )
                    .with_cause(err.to_string())));
                }
            }
        };

        let text = if !self.bom_checked && !decoded.is_empty() {
            self.bom_checked = true;
            decoded
                .strip_prefix('\u{FEFF}')
                .unwrap_or(&decoded)
                .to_owned()
        } else {
            decoded
        };

        Some(Ok(text))
    }
}

fn too_large_error(verb: &str, display: &str) -> FsError {
    FsError::new(
        FsErrorCode::TooLarge,
        format!("cannot {verb} \"{display}\": larger than the execution host connection carries"),
        "payload within execution-host connection max_message_bytes",
        "content exceeds execution-host message capacity",
        "harness-fs::exec_host::too_large_error (dsh util/file-operations/src/index.ts:257-258)",
        "use stream_text or read_byte_range for large files",
    )
}

fn describe_file_op_info(meta: &fs::Metadata, follow: bool) -> FileOperationInfo {
    let entry_type = if follow {
        match entry_type_of(meta) {
            FsEntryType::File => FsPathEntryType::File,
            FsEntryType::Directory => FsPathEntryType::Directory,
            FsEntryType::Other => FsPathEntryType::Other,
        }
    } else {
        path_entry_type_of(meta)
    };
    FileOperationInfo {
        version: version_of_metadata(meta).as_str().to_owned(),
        entry_type,
        size: meta.len(),
        mode: file_mode_bits(meta).unwrap_or(0),
    }
}

/// In-process local adapter (`own-design`) executing [`FileOperationRequest`] via
/// [`LocalFileSystem`] and shared `local.rs` helpers so exec-host and local file rules
/// cannot diverge (`upstream/dsh/packages/fs/fs-exec-host/src/index.ts:1-8`).
///
/// Intended for testing and in-process daemon simulation; does NOT implement sandbox
/// enforcement (deferred to the dedicated P0 `fs-sandbox` batch).
pub struct LocalExecHostFileRunner {
    local: LocalFileSystem,
    limits: ExecHostLimits,
}

impl LocalExecHostFileRunner {
    /// Create a local in-process runner rooted at `cwd` with connection framing `limits`.
    pub fn new(cwd: impl Into<PathBuf>, limits: ExecHostLimits) -> Result<Self, FsError> {
        let local = LocalFileSystem::new(LocalFileSystemConfig::new(cwd))?;
        Ok(Self { local, limits })
    }

    /// Borrow the underlying [`LocalFileSystem`].
    pub fn local(&self) -> &LocalFileSystem {
        &self.local
    }

    fn execute_request(
        &self,
        request: &FileOperationRequest,
        abort: Option<&AtomicBool>,
    ) -> Result<FileOperationResult, FsError> {
        let base_cwd = &self.local.config().cwd;
        let max_msg = self.limits.max_message_bytes;

        match request {
            FileOperationRequest::Resolve { path, cwd } => {
                check_aborted(abort, "resolve")?;
                let (display, real) =
                    resolve_path_no_home(base_cwd, path, cwd.as_deref().map(Path::new))?;
                check_aborted(abort, "resolve")?;
                Ok(FileOperationResult::Resolve { display, real })
            }
            FileOperationRequest::Stat { path } => {
                check_aborted(abort, "stat")?;
                let info = probe_metadata(Path::new(path), true)?;
                check_aborted(abort, "stat")?;
                Ok(FileOperationResult::Stat(
                    info.map(|m| describe_file_op_info(&m, true)),
                ))
            }
            FileOperationRequest::Lstat { path, cwd } => {
                check_aborted(abort, "lstat")?;
                if path.trim().is_empty() {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        "file_path must be a non-empty string",
                        "non-empty path",
                        "empty or whitespace-only path",
                        "harness-fs::exec_host::LocalExecHostFileRunner::lstat (dsh util/file-operations/src/index.ts:619)",
                        "provide a non-empty file path",
                    ));
                }
                if path.contains('\0') {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        "file_path must not contain NUL bytes",
                        "path without NUL characters",
                        "path containing NUL byte",
                        "harness-fs::exec_host::LocalExecHostFileRunner::lstat (dsh util/file-operations/src/index.ts:619)",
                        "remove NUL bytes from the requested path",
                    ));
                }
                let effective_cwd = cwd.as_deref().map(Path::new).unwrap_or(base_cwd.as_path());
                let display = build_display_path(base_cwd, effective_cwd, path);
                if display.contains('\0') {
                    return Err(FsError::new(
                        FsErrorCode::NotFound,
                        "file_path must not contain NUL bytes",
                        "path without NUL characters",
                        "path containing NUL byte",
                        "harness-fs::exec_host::LocalExecHostFileRunner::lstat (dsh util/file-operations/src/index.ts:619)",
                        "remove NUL bytes from the requested path or cwd",
                    ));
                }
                let info = probe_metadata(Path::new(&display), false)?;
                check_aborted(abort, "lstat")?;
                Ok(FileOperationResult::Lstat(
                    info.map(|m| describe_file_op_info(&m, false)),
                ))
            }
            FileOperationRequest::List { path, display } => {
                check_aborted(abort, "list")?;
                let dir_path = Path::new(path);
                let info = match fs::metadata(dir_path) {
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
                        "harness-fs::exec_host::LocalExecHostFileRunner::list (dsh util/file-operations/src/index.ts:595)",
                        "check the directory path exists before listing",
                    ));
                };
                if !info.is_dir() {
                    return Err(FsError::new(
                        FsErrorCode::NotDirectory,
                        format!("cannot list \"{display}\": not a directory"),
                        "directory target",
                        entry_type_of(&info).as_str(),
                        "harness-fs::exec_host::LocalExecHostFileRunner::list (dsh util/file-operations/src/index.ts:596)",
                        "pass a directory path to list_dir",
                    ));
                }

                let mut names = Vec::new();
                let read_dir =
                    fs::read_dir(dir_path).map_err(|e| fs_error_from_io("list", display, &e))?;
                for item in read_dir {
                    let entry = item.map_err(|e| fs_error_from_io("list", display, &e))?;
                    names.push(entry.file_name().to_string_lossy().into_owned());
                }
                names.sort();

                let mut entries = Vec::with_capacity(names.len());
                let mut units: u64 = 0;
                for name in names {
                    check_aborted(abort, "list")?;
                    let (_, real) = resolve_path_no_home(base_cwd, &name, Some(dir_path))?;
                    let child_display = build_display_path(base_cwd, Path::new(display), &name);
                    let child_meta = probe_metadata(Path::new(&real), true)?;
                    let entry = FileOperationListEntry {
                        name,
                        display: child_display,
                        real,
                        info: child_meta.map(|m| describe_file_op_info(&m, true)),
                    };
                    // Match DSH per-entry sizing (`util/file-operations/src/index.ts:609-610`).
                    let entry_units = (utf16_len(&entry.name)
                        + utf16_len(&entry.display)
                        + utf16_len(&entry.real)
                        + 96) as u64;
                    units = units.saturating_add(entry_units);
                    if !fits_message_text(units, max_msg) {
                        return Err(too_large_error("list", display));
                    }
                    entries.push(entry);
                }
                check_aborted(abort, "list")?;
                Ok(FileOperationResult::List(entries))
            }
            FileOperationRequest::Read { path, display } => {
                let meta = stat_regular_file(Path::new(path), display, abort)?;
                if !fits_message_text(meta.len(), max_msg) {
                    return Err(too_large_error("read", display));
                }
                let local_target = FsTarget {
                    target_key: FsTargetKey::new(path.clone()),
                    display_path: display.clone(),
                };
                let text = self.local.read_text(&local_target, abort)?;
                Ok(FileOperationResult::Read(text))
            }
            FileOperationRequest::ReadRegular {
                path,
                cwd,
                stream_min_size,
            } => {
                check_aborted(abort, "read")?;
                let (display, real) =
                    resolve_path_no_home(base_cwd, path, cwd.as_deref().map(Path::new))?;
                let meta = probe_metadata(Path::new(&real), true)?;
                let Some(meta) = meta else {
                    return Ok(FileOperationResult::ReadRegular(
                        FileOperationReadRegular::Absent { display, real },
                    ));
                };
                let info = describe_file_op_info(&meta, true);
                if info.entry_type != FsPathEntryType::File {
                    return Ok(FileOperationResult::ReadRegular(
                        FileOperationReadRegular::NotFile {
                            display,
                            real,
                            info,
                        },
                    ));
                }
                if stream_min_size.is_some_and(|min_size| info.size >= min_size) {
                    return Ok(FileOperationResult::ReadRegular(
                        FileOperationReadRegular::Stream {
                            display,
                            real,
                            info,
                        },
                    ));
                }
                if !fits_message_text(info.size, max_msg) {
                    return Err(too_large_error("read", &display));
                }
                let local_target = FsTarget {
                    target_key: FsTargetKey::new(real.clone()),
                    display_path: display.clone(),
                };
                let content = self.local.read_text(&local_target, abort)?;
                Ok(FileOperationResult::ReadRegular(
                    FileOperationReadRegular::File {
                        display,
                        real,
                        info,
                        content,
                    },
                ))
            }
            FileOperationRequest::Text {
                bytes,
                tail,
                offset,
                final_chunk,
                display,
            } => {
                check_aborted(abort, "read")?;
                let sampled_len = if *offset < TEXT_NUL_SAMPLE_BYTES as u64 {
                    let remaining = (TEXT_NUL_SAMPLE_BYTES as u64 - *offset) as usize;
                    bytes.len().min(remaining)
                } else {
                    0
                };
                if bytes[..sampled_len].contains(&0) {
                    return Err(FsError::new(
                        FsErrorCode::NotText,
                        format!("cannot read \"{display}\": binary file"),
                        "UTF-8 text without NUL bytes in leading 8192-byte sample",
                        "NUL byte detected in leading sample",
                        "harness-fs::exec_host::LocalExecHostFileRunner::text (dsh util/file-operations/src/index.ts:635-636)",
                        "use read_bytes for binary files",
                    ));
                }
                let mut joined = Vec::with_capacity(tail.len() + bytes.len());
                joined.extend_from_slice(tail);
                joined.extend_from_slice(bytes);
                let max_cut = if *final_chunk { 0 } else { 3.min(joined.len()) };
                let strip_bom = *offset <= tail.len() as u64;
                for cut in 0..=max_cut {
                    let split = joined.len() - cut;
                    let rest = &joined[split..];
                    if cut > 0 && !is_unfinished_utf8_sequence(rest) {
                        continue;
                    }
                    if let Ok(decoded) = std::str::from_utf8(&joined[..split]) {
                        let text = if strip_bom {
                            decoded.strip_prefix('\u{FEFF}').unwrap_or(decoded)
                        } else {
                            decoded
                        };
                        return Ok(FileOperationResult::Text {
                            text: text.to_owned(),
                            tail: rest.to_vec(),
                        });
                    }
                }
                Err(FsError::new(
                    FsErrorCode::NotText,
                    format!("cannot read \"{display}\": invalid UTF-8 text"),
                    "valid UTF-8 byte sequence",
                    "invalid or truncated UTF-8 sequence",
                    "harness-fs::exec_host::LocalExecHostFileRunner::text (dsh util/file-operations/src/index.ts:655)",
                    "use read_bytes for non-UTF-8 files",
                ))
            }
            FileOperationRequest::Bytes {
                path,
                display,
                max_bytes,
            } => {
                let local_target = FsTarget {
                    target_key: FsTargetKey::new(path.clone()),
                    display_path: display.clone(),
                };
                let bytes = self.local.read_bytes(&local_target, *max_bytes, abort)?;
                Ok(FileOperationResult::Bytes(bytes))
            }
            FileOperationRequest::ByteRange {
                path,
                display,
                offset,
                length,
            } => {
                let _meta = stat_regular_file(Path::new(path), display, abort)?;
                check_aborted(abort, "read")?;
                if *length == 0 {
                    return Ok(FileOperationResult::ByteRange(Vec::new()));
                }
                if length.saturating_add(EXEC_HOST_MESSAGE_MARGIN_BYTES) > max_msg {
                    return Err(too_large_error("read", display));
                }
                let local_target = FsTarget {
                    target_key: FsTargetKey::new(path.clone()),
                    display_path: display.clone(),
                };
                let bytes = self.local.read_byte_range(
                    &local_target,
                    FsByteRange {
                        offset: *offset,
                        length: *length,
                    },
                    abort,
                )?;
                Ok(FileOperationResult::ByteRange(bytes))
            }
            FileOperationRequest::Write {
                path,
                display,
                content,
                expected,
                basis_max_bytes,
            } => self.local.with_locks(&[path.as_str()], || {
                let target_path = Path::new(path);
                check_aborted(abort, "write")?;
                let existing = check_write_target(target_path, display, expected.as_ref())?;
                let before = match (&existing, content) {
                    (Some(_), FileOperationWriteContent::Text(text))
                        if text.len() < *basis_max_bytes =>
                    {
                        read_diff_basis(target_path, *basis_max_bytes, abort)?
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
                let version = version_after(target_path)?.as_str().to_owned();
                Ok(FileOperationResult::Write {
                    operation,
                    version,
                    before,
                })
            }),
            FileOperationRequest::Edit {
                path,
                display,
                edit,
                expected,
            } => self.local.with_locks(&[path.as_str()], || {
                let target_path = Path::new(path);
                check_aborted(abort, "edit")?;
                let expected_ver = expected.as_ref().map(|v| FsVersion::new(v.clone()));
                let existing =
                    require_regular_file(target_path, display, "edit", expected_ver.as_ref())?;
                if !fits_message_text(existing.len(), max_msg) {
                    return Err(too_large_error("edit", display));
                }
                let (before, crlf) = read_for_edit(target_path, display, abort)?;
                let after = apply_literal_edit(&before, edit, display)?;
                let total_units = utf16_len(&before).saturating_add(utf16_len(&after)) as u64;
                if !fits_message_text(total_units, max_msg) {
                    return Err(too_large_error("edit", display));
                }
                let restored = restore_line_endings(&after, crlf);
                publish_atomic(
                    target_path,
                    display,
                    restored.as_bytes(),
                    file_mode_bits(&existing),
                    false,
                    abort,
                )?;
                let version = version_after(target_path)?.as_str().to_owned();
                Ok(FileOperationResult::Edit {
                    version,
                    before,
                    after,
                })
            }),
            FileOperationRequest::Load {
                path,
                display,
                verb,
                expected,
                destination,
            } => {
                let target_path = Path::new(path);
                check_aborted(abort, verb)?;
                let expected_ver = expected.as_ref().map(|v| FsVersion::new(v.clone()));
                let existing =
                    require_regular_file(target_path, display, verb, expected_ver.as_ref())?;
                if let Some(dest) = destination {
                    let _ = check_write_target(
                        Path::new(&dest.path),
                        &dest.display,
                        dest.expected.as_ref(),
                    )?;
                }
                if !fits_message_text(existing.len(), max_msg) {
                    return Err(too_large_error(verb, display));
                }
                let (content, crlf) = read_for_edit(target_path, display, abort)?;
                let version = version_of_metadata(&existing).as_str().to_owned();
                Ok(FileOperationResult::Load {
                    content,
                    crlf,
                    version,
                })
            }
            FileOperationRequest::Store {
                path,
                display,
                verb,
                content,
                crlf,
                version,
            } => self.local.with_locks(&[path.as_str()], || {
                let target_path = Path::new(path);
                check_aborted(abort, verb)?;
                let expected_ver = FsVersion::new(version.clone());
                let existing =
                    require_regular_file(target_path, display, verb, Some(&expected_ver))?;
                let restored = restore_line_endings(content, *crlf);
                publish_atomic(
                    target_path,
                    display,
                    restored.as_bytes(),
                    file_mode_bits(&existing),
                    false,
                    abort,
                )?;
                let new_version = version_after(target_path)?.as_str().to_owned();
                Ok(FileOperationResult::Store {
                    version: new_version,
                })
            }),
            FileOperationRequest::Delete {
                path,
                display,
                expected,
                basis_max_bytes,
            } => self.local.with_locks(&[path.as_str()], || {
                let target_path = Path::new(path);
                check_aborted(abort, "delete")?;
                let expected_ver = expected.as_ref().map(|v| FsVersion::new(v.clone()));
                let _existing =
                    require_regular_file(target_path, display, "delete", expected_ver.as_ref())?;
                let before = read_diff_basis(target_path, *basis_max_bytes, abort)?;
                check_aborted(abort, "delete")?;
                if let Some(failure) = remove_regular_file(target_path, display) {
                    return Err(FsError::new(
                        failure.code,
                        failure.message,
                        "removable regular file",
                        "host unlink failed",
                        "harness-fs::exec_host::LocalExecHostFileRunner::delete (dsh util/file-operations/src/index.ts:817-818)",
                        "check permissions and file state before retrying delete",
                    ));
                }
                Ok(FileOperationResult::Delete { before })
            }),
            FileOperationRequest::Move {
                source,
                source_display,
                source_version,
                destination,
                destination_display,
                content,
                crlf,
                expected,
                basis_max_bytes,
            } => {
                if source == destination {
                    return Err(FsError::new(
                        FsErrorCode::SameTarget,
                        format!("cannot move \"{source_display}\" to itself"),
                        "distinct source and destination paths",
                        format!("both resolve to \"{source_display}\""),
                        "harness-fs::exec_host::LocalExecHostFileRunner::move (dsh util/file-operations/src/index.ts:823)",
                        "choose a different destination path",
                    ));
                }
                self.local
                    .with_locks(&[source.as_str(), destination.as_str()], || {
                        let src_path = Path::new(source);
                        let dst_path = Path::new(destination);
                        check_aborted(abort, "move")?;
                        let src_ver = FsVersion::new(source_version.clone());
                        let src_info = require_regular_file(
                            src_path,
                            source_display,
                            "move",
                            Some(&src_ver),
                        )?;
                        let dst_existing = check_write_target(
                            dst_path,
                            destination_display,
                            expected.as_ref(),
                        )?;
                        let stored = restore_line_endings(content, *crlf);
                        let before = if dst_existing.is_some() && stored.len() < *basis_max_bytes {
                            read_diff_basis(dst_path, *basis_max_bytes, abort)?
                        } else {
                            None
                        };
                        check_aborted(abort, "move")?;
                        // After this checkpoint both effects complete and are reported even if abort
                        // arrives (`util/file-operations/src/index.ts:832-835`).
                        let create_if_absent =
                            matches!(expected, Some(FsWriteIntent::CreateIfAbsent));
                        publish_atomic(
                            dst_path,
                            destination_display,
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
                        let version = version_after(dst_path)?.as_str().to_owned();
                        let source_failure = remove_regular_file(src_path, source_display);
                        Ok(FileOperationResult::Move {
                            operation,
                            version,
                            before,
                            source_failure,
                        })
                    })
            }
        }
    }
}

impl ExecHostFileRunner for LocalExecHostFileRunner {
    fn limits(&self) -> ExecHostLimits {
        self.limits
    }

    fn run(
        &self,
        _handle: &ExecHostHandle,
        request: &FileOperationRequest,
        options: ExecHostRunOptions<'_>,
    ) -> Result<FileOperationResult, ExecHostRunError> {
        self.execute_request(request, options.abort)
            .map_err(|fs_err| ExecHostRunError::remote_fs_error(&fs_err))
    }
}
