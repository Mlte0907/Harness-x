//! Filesystem vocabulary: opaque branded target/version tokens, metadata types,
//! write/edit/delete/move requests & outcomes, the 16-code error taxonomy, and
//! host `errno` classification.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs/src/types.ts:12-238` (`FsTargetKey`, `FsVersion`,
//!     `FsObservation`, `FsTarget`, `FsInfo`, `FsPathInfo`, `FsDirEntry`, `FsWriteIntent`,
//!     `FsWriteOutcome`, `FsWriteBytesOutcome`, `FsEditRequest`, `FsEditOutcome`,
//!     `FsDeleteOutcome`, `FsMoveSourceFailure`, `FsMoveOutcome`, `FS_ERROR_CODES`,
//!     `FsErrorCode`, `FsError`)
//!   - `upstream/dsh/packages/fs/fs/src/errno.ts:18-33` (`fsErrorFromErrno`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making illegal states
//!     unrepresentable: e.g., `FsMoveSourceRemoval` pairs `Retained` with
//!     `FsMoveSourceFailure` so `source_deleted == false` can never lack failure info)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured `FsError` carrying
//!     `code`, `expected`, `found`, `location`, `fix_hint` alongside DSH `message`)
//! - **Own design (`own-design`)**:
//!   - `FsTargetKey` and `FsVersion` constructors are `pub(crate)` so external
//!     consumers cannot forge or parse backend identities.
//!   - Synchronous `FsResolveOptions` replaces `AbortSignal` with `Option<Arc<AtomicBool>>`.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use harness_types::{ErrorCode, HarnessError};

use crate::fs_patch::PatchHunk;

/// Opaque key for stale guards and target lookup
/// (`upstream/dsh/packages/fs/fs/src/types.ts:16`).
///
/// The local backend derives this from canonical realpath; consumers MUST NOT
/// manufacture or parse this value. Its constructor is `pub(crate)`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FsTargetKey(String);

impl FsTargetKey {
    /// Brand a backend target key string (crate-internal only).
    pub(crate) fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    /// Borrow the raw backend key inside `harness-fs`.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FsTargetKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FsTargetKey").field(&self.0).finish()
    }
}

/// Opaque file-version token used for guarded writes, edits, deletes, and moves
/// (`upstream/dsh/packages/fs/fs/src/types.ts:34`).
///
/// The local backend derives this from high-resolution stat identity and freshness
/// fields (`dev:ino:size:mtimeNs:ctimeNs`). Consumers MUST NOT forge or interpret it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FsVersion(String);

impl FsVersion {
    /// Brand a backend version string (crate-internal only).
    pub(crate) fn new(version: impl Into<String>) -> Self {
        Self(version.into())
    }

    /// Borrow the raw backend version token inside `harness-fs`.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for FsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("FsVersion").field(&self.0).finish()
    }
}

/// One authoritative observation of a target (`upstream/dsh/packages/fs/fs/src/types.ts:51-53`).
///
/// A [`FsObservation::Present`] observation carries the freshness token used by guarded
/// replacements and edits; [`FsObservation::Absent`] authorizes only a guarded create,
/// never an edit or delete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsObservation {
    Present { version: FsVersion },
    Absent,
}

/// A path resolved by a backend into a stable identity
/// (`upstream/dsh/packages/fs/fs/src/types.ts:59-67`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FsTarget {
    /// Opaque key for stale guards and target lookup.
    pub target_key: FsTargetKey,
    /// Caller/model-facing display path (before symlink resolution on local backends).
    pub display_path: String,
}

/// Entry classification returned by link-following `stat` and `listDir`
/// (`upstream/dsh/packages/fs/fs/src/types.ts:78`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsEntryType {
    File,
    Directory,
    Other,
}

impl FsEntryType {
    /// Stable lowercase string matching DSH `FsInfo['type']`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Other => "other",
        }
    }
}

/// Path entry classification returned by non-following `lstat`
/// (`upstream/dsh/packages/fs/fs/src/types.ts:92`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsPathEntryType {
    File,
    Directory,
    Symlink,
    Other,
}

impl FsPathEntryType {
    /// Stable lowercase string matching DSH `FsPathInfo['type']`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
}

/// Metadata returned by [`crate::FileSystem::stat`]
/// (`upstream/dsh/packages/fs/fs/src/types.ts:75-82`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsInfo {
    /// Opaque freshness token of the target right now.
    pub version: FsVersion,
    /// Regular file, directory, or other (links are followed).
    pub entry_type: FsEntryType,
    /// Byte size when the backend can report it.
    pub size: Option<u64>,
}

/// Metadata returned by [`crate::FileSystem::lstat`] without following a final symlink
/// (`upstream/dsh/packages/fs/fs/src/types.ts:89-96`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsPathInfo {
    /// Opaque freshness token of the path entry right now.
    pub version: FsVersion,
    /// Regular file, directory, symlink, or other.
    pub entry_type: FsPathEntryType,
    /// Byte size when the backend can report it.
    pub size: Option<u64>,
}

/// One direct child returned by [`crate::FileSystem::list_dir`]
/// (`upstream/dsh/packages/fs/fs/src/types.ts:102-113`).
///
/// Listing returns metadata and resolved targets only; it never reads file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsDirEntry {
    /// Basename of the child inside the listed directory.
    pub name: String,
    /// Regular file, directory, or other.
    pub entry_type: FsEntryType,
    /// Resolved child target for follow-up operations.
    pub target: FsTarget,
    /// Opaque freshness token when cheaply available.
    pub version: Option<FsVersion>,
    /// Byte size of a regular file when available.
    pub size: Option<u64>,
}

/// Guarded write intent (`upstream/dsh/packages/fs/fs/src/types.ts:120-122`).
///
/// Passing `None` as the intent to `write_text` / `write_bytes` means unconditional
/// create-or-overwrite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsWriteIntent {
    /// Reject an existing target with `FS_NOT_OBSERVED`.
    CreateIfAbsent,
    /// Reject absence or version mismatch with `FS_STALE_VERSION`.
    ReplaceIfVersion { version: FsVersion },
}

/// Whether a write created a new file or replaced an existing one
/// (`upstream/dsh/packages/fs/fs/src/types.ts:127`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsWriteOperation {
    Create,
    Update,
}

impl FsWriteOperation {
    /// Stable lowercase string matching DSH `'create' | 'update'`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
        }
    }
}

/// Outcome of a full-file UTF-8 text write (`upstream/dsh/packages/fs/fs/src/types.ts:125-141`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsWriteOutcome {
    /// Whether the write created a new file or replaced an existing one.
    pub operation: FsWriteOperation,
    /// Opaque version of the file after the write.
    pub version: FsVersion,
    /// LF-normalized content before the write, or `None` on create / binary / over-limit basis.
    pub before: Option<String>,
    /// LF-normalized content after the write (shares `before`'s diff basis).
    pub after: String,
}

/// Outcome of a full-file verbatim byte write
/// (`upstream/dsh/packages/fs/fs/src/types.ts:148-153`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsWriteBytesOutcome {
    /// Whether the write created a new file or replaced an existing one.
    pub operation: FsWriteOperation,
    /// Opaque version of the file after the write.
    pub version: FsVersion,
}

/// A literal-replacement edit request (`upstream/dsh/packages/fs/fs/src/types.ts:156-163`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEditRequest {
    /// Literal non-empty text to replace (matched after LF normalization).
    pub old_string: String,
    /// Literal replacement text (empty string deletes the match).
    pub new_string: String,
    /// Replace every match instead of requiring exactly one.
    pub replace_all: bool,
}

/// Outcome of a literal edit (`upstream/dsh/packages/fs/fs/src/types.ts:166-178`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsEditOutcome {
    /// Opaque version of the file after the edit.
    pub version: FsVersion,
    /// LF-normalized content before the edit.
    pub before: String,
    /// LF-normalized content after the edit.
    pub after: String,
}

/// Outcome of a guarded delete (`upstream/dsh/packages/fs/fs/src/types.ts:181-184`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsDeleteOutcome {
    /// LF-normalized removed content, or `None` when unavailable, binary, or over-limit.
    pub before: Option<String>,
}

/// Serializable failure after a move published its destination but retained its source
/// (`upstream/dsh/packages/fs/fs/src/types.ts:187-192`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMoveSourceFailure {
    /// Filesystem failure code for source removal.
    pub code: FsErrorCode,
    /// Diagnostic identifying the source and the failed removal.
    pub message: String,
}

/// Source-removal status after a move publishes its destination (closed enum preventing
/// inconsistent `source_deleted` / `source_failure` pairs; Blood `style.txt:36-46`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsMoveSourceRemoval {
    /// Source file was removed cleanly after destination publication.
    Deleted,
    /// Destination was published, but removing the source failed with the given diagnostic.
    Retained(FsMoveSourceFailure),
}

/// Outcome of a file move (`upstream/dsh/packages/fs/fs/src/types.ts:195-197`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMoveOutcome {
    /// Bounded LF-normalized source content captured under the move lock.
    pub source_before: Option<String>,
    /// Published destination outcome.
    pub destination: FsWriteOutcome,
    /// Whether the source was removed or retained with a failure diagnostic.
    pub source_removal: FsMoveSourceRemoval,
}

impl FsMoveOutcome {
    /// Returns `true` when the source was removed (`sourceDeleted: true` in DSH).
    pub fn source_deleted(&self) -> bool {
        matches!(self.source_removal, FsMoveSourceRemoval::Deleted)
    }

    /// Returns the source-removal failure if the source was retained.
    pub fn source_failure(&self) -> Option<&FsMoveSourceFailure> {
        match &self.source_removal {
            FsMoveSourceRemoval::Deleted => None,
            FsMoveSourceRemoval::Retained(failure) => Some(failure),
        }
    }
}

/// Options for [`crate::FileSystem::resolve`] and [`crate::FileSystem::lstat`]
/// (`upstream/dsh/packages/fs/fs/src/index.ts:154,210`).
#[derive(Debug, Clone, Default)]
pub struct FsResolveOptions {
    /// Optional base directory override for relative paths.
    pub cwd: Option<PathBuf>,
    /// Optional synchronous cancellation flag (replaces `AbortSignal`).
    pub abort: Option<Arc<AtomicBool>>,
}

impl FsResolveOptions {
    /// Construct options with a specific `cwd` override.
    pub fn with_cwd(cwd: impl Into<PathBuf>) -> Self {
        Self {
            cwd: Some(cwd.into()),
            abort: None,
        }
    }

    /// Attach a cancellation flag.
    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }
}

/// Byte window specification for [`crate::FileSystem::read_byte_range`]
/// (`upstream/dsh/packages/fs/fs/src/index.ts:261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsByteRange {
    /// 0-based first byte offset.
    pub offset: u64,
    /// Maximum number of bytes to read.
    pub length: usize,
}

/// Options for [`crate::FileSystem::move_file`]
/// (`upstream/dsh/packages/fs/fs/src/index.ts:403-413`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsMoveOptions {
    /// Optional ordered hunks applied to source text before publishing at destination.
    pub hunks: Option<Vec<PatchHunk>>,
    /// Optional version guard on the source file.
    pub expected_source: Option<FsVersion>,
    /// Optional write intent guard on the destination file.
    pub expected_destination: Option<FsWriteIntent>,
}

/// All 16 stable filesystem error code wire strings
/// (`upstream/dsh/packages/fs/fs/src/types.ts:200-217`).
pub const FS_ERROR_CODES: [&str; 16] = [
    "FS_NOT_FOUND",
    "FS_NOT_DIRECTORY",
    "FS_NOT_TEXT",
    "FS_NOT_REGULAR_FILE",
    "FS_TOO_LARGE",
    "FS_PERMISSION_DENIED",
    "FS_SANDBOX_DENIED",
    "FS_IO_ERROR",
    "FS_STALE_VERSION",
    "FS_NOT_OBSERVED",
    "FS_AMBIGUOUS_EDIT",
    "FS_EDIT_NOT_FOUND",
    "FS_ABORTED",
    "FS_PATCH_MISMATCH",
    "FS_SAME_TARGET",
    "FS_ALREADY_EXISTS",
];

/// Machine-routable filesystem failure codes matching DSH `FS_ERROR_CODES`
/// (`upstream/dsh/packages/fs/fs/src/types.ts:200-220`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsErrorCode {
    NotFound,
    NotDirectory,
    NotText,
    NotRegularFile,
    TooLarge,
    PermissionDenied,
    SandboxDenied,
    IoError,
    StaleVersion,
    NotObserved,
    AmbiguousEdit,
    EditNotFound,
    Aborted,
    PatchMismatch,
    SameTarget,
    AlreadyExists,
}

impl FsErrorCode {
    /// Exact uppercase wire string matching DSH `FS_ERROR_CODES`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "FS_NOT_FOUND",
            Self::NotDirectory => "FS_NOT_DIRECTORY",
            Self::NotText => "FS_NOT_TEXT",
            Self::NotRegularFile => "FS_NOT_REGULAR_FILE",
            Self::TooLarge => "FS_TOO_LARGE",
            Self::PermissionDenied => "FS_PERMISSION_DENIED",
            Self::SandboxDenied => "FS_SANDBOX_DENIED",
            Self::IoError => "FS_IO_ERROR",
            Self::StaleVersion => "FS_STALE_VERSION",
            Self::NotObserved => "FS_NOT_OBSERVED",
            Self::AmbiguousEdit => "FS_AMBIGUOUS_EDIT",
            Self::EditNotFound => "FS_EDIT_NOT_FOUND",
            Self::Aborted => "FS_ABORTED",
            Self::PatchMismatch => "FS_PATCH_MISMATCH",
            Self::SameTarget => "FS_SAME_TARGET",
            Self::AlreadyExists => "FS_ALREADY_EXISTS",
        }
    }

    /// Parse a wire string back into [`FsErrorCode`].
    pub fn from_code_str(code: &str) -> Option<Self> {
        match code {
            "FS_NOT_FOUND" => Some(Self::NotFound),
            "FS_NOT_DIRECTORY" => Some(Self::NotDirectory),
            "FS_NOT_TEXT" => Some(Self::NotText),
            "FS_NOT_REGULAR_FILE" => Some(Self::NotRegularFile),
            "FS_TOO_LARGE" => Some(Self::TooLarge),
            "FS_PERMISSION_DENIED" => Some(Self::PermissionDenied),
            "FS_SANDBOX_DENIED" => Some(Self::SandboxDenied),
            "FS_IO_ERROR" => Some(Self::IoError),
            "FS_STALE_VERSION" => Some(Self::StaleVersion),
            "FS_NOT_OBSERVED" => Some(Self::NotObserved),
            "FS_AMBIGUOUS_EDIT" => Some(Self::AmbiguousEdit),
            "FS_EDIT_NOT_FOUND" => Some(Self::EditNotFound),
            "FS_ABORTED" => Some(Self::Aborted),
            "FS_PATCH_MISMATCH" => Some(Self::PatchMismatch),
            "FS_SAME_TARGET" => Some(Self::SameTarget),
            "FS_ALREADY_EXISTS" => Some(Self::AlreadyExists),
            _ => None,
        }
    }

    /// Map [`FsErrorCode`] onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::NotFound | Self::EditNotFound => ErrorCode::NotFound,
            Self::PermissionDenied | Self::SandboxDenied => ErrorCode::CapabilityDenied,
            Self::NotDirectory
            | Self::NotText
            | Self::NotRegularFile
            | Self::TooLarge
            | Self::AmbiguousEdit
            | Self::PatchMismatch
            | Self::SameTarget => ErrorCode::InvalidInput,
            Self::StaleVersion | Self::NotObserved | Self::AlreadyExists | Self::Aborted => {
                ErrorCode::InvalidState
            }
            Self::IoError => ErrorCode::IoError,
        }
    }
}

impl fmt::Display for FsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured filesystem failure carrying DSH's [`FsErrorCode`] + `message` together
/// with Blood/AGENTS §6 machine-readable diagnostic fields (`expected`, `found`,
/// `location`, `fix_hint`).
///
/// Error fields MUST never contain API keys, tokens, passwords, or raw secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsError {
    /// Stable machine-routable filesystem error code.
    pub code: FsErrorCode,
    /// DSH-compatible diagnostic message shown to callers/models.
    pub message: String,
    /// What precondition, target type, or invariant was expected.
    pub expected: String,
    /// What was actually observed.
    pub found: String,
    /// Crate/module symbol and upstream location where the failure originated.
    pub location: String,
    /// Actionable remediation hint for agents/callers.
    pub fix_hint: String,
    /// Optional sanitized underlying cause description.
    pub cause: Option<String>,
}

impl FsError {
    /// Construct a fully structured [`FsError`].
    pub fn new(
        code: FsErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
            cause: None,
        }
    }

    /// Attach a sanitized underlying cause string.
    pub fn with_cause(mut self, cause: impl Into<String>) -> Self {
        self.cause = Some(cause.into());
        self
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_error_code(),
            self.expected.clone(),
            format!("[{}] {}: {}", self.code, self.message, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for FsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for FsError {}

/// Classify a host [`std::io::Error`] into a structured [`FsError`] matching DSH
/// `fsErrorFromErrno` (`upstream/dsh/packages/fs/fs/src/errno.ts:18-32`):
/// - `ENOENT` / `ENOTDIR` -> `FS_NOT_FOUND`
/// - `EACCES` / `EPERM` -> `FS_PERMISSION_DENIED`
/// - `EISDIR` -> `FS_NOT_REGULAR_FILE`
/// - any other errno (including `EEXIST` unless handled specifically by caller) -> `FS_IO_ERROR`
pub fn fs_error_from_io(operation: &str, display_path: &str, err: &io::Error) -> FsError {
    if let Some(raw) = err.raw_os_error() {
        return fs_error_from_errno(operation, display_path, raw, &err.to_string());
    }
    let failure = format!("cannot {operation} \"{display_path}\"");
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => FsError::new(
            FsErrorCode::NotFound,
            format!("{failure}: not found"),
            "existing path with directory ancestors",
            format!("io::{:?}", err.kind()),
            "harness-fs::types::fs_error_from_io (dsh fs/src/errno.ts:21-24)",
            "verify the path exists and parent segments are directories",
        )
        .with_cause(err.to_string()),
        io::ErrorKind::PermissionDenied => FsError::new(
            FsErrorCode::PermissionDenied,
            format!("{failure}: permission denied"),
            "accessible filesystem permissions",
            format!("io::{:?}", err.kind()),
            "harness-fs::types::fs_error_from_io (dsh fs/src/errno.ts:25-27)",
            "check file/directory permissions or adjust target path",
        )
        .with_cause(err.to_string()),
        io::ErrorKind::IsADirectory => FsError::new(
            FsErrorCode::NotRegularFile,
            format!("{failure}: not a regular file"),
            "regular file target",
            "directory (EISDIR)",
            "harness-fs::types::fs_error_from_io (dsh fs/src/errno.ts:28-29)",
            "pass a regular file path instead of a directory",
        )
        .with_cause(err.to_string()),
        _ => FsError::new(
            FsErrorCode::IoError,
            format!("{failure}: {err}"),
            "successful host filesystem operation",
            format!("io::{:?}", err.kind()),
            "harness-fs::types::fs_error_from_io (dsh fs/src/errno.ts:30-31)",
            "inspect host I/O condition and retry if transient",
        )
        .with_cause(err.to_string()),
    }
}

/// Standard POSIX errno numbers shared by Linux and macOS (pure `std`, zero `libc` dep).
pub mod posix_errno {
    /// Operation not permitted (`EPERM`).
    pub const EPERM: i32 = 1;
    /// No such file or directory (`ENOENT`).
    pub const ENOENT: i32 = 2;
    /// Permission denied (`EACCES`).
    pub const EACCES: i32 = 13;
    /// File exists (`EEXIST`).
    pub const EEXIST: i32 = 17;
    /// Not a directory (`ENOTDIR`).
    pub const ENOTDIR: i32 = 20;
    /// Is a directory (`EISDIR`).
    pub const EISDIR: i32 = 21;
}

/// Classify a raw POSIX errno integer into a structured [`FsError`] matching DSH
/// `fsErrorFromErrno` (`upstream/dsh/packages/fs/fs/src/errno.ts:18-32`).
pub fn fs_error_from_errno(
    operation: &str,
    display_path: &str,
    raw_errno: i32,
    detail: &str,
) -> FsError {
    let failure = format!("cannot {operation} \"{display_path}\"");
    match raw_errno {
        posix_errno::ENOENT | posix_errno::ENOTDIR => FsError::new(
            FsErrorCode::NotFound,
            format!("{failure}: not found"),
            "existing path with directory ancestors",
            format!("errno {raw_errno}"),
            "harness-fs::types::fs_error_from_errno (dsh fs/src/errno.ts:21-24)",
            "verify the path exists and parent segments are directories",
        )
        .with_cause(detail.to_owned()),
        posix_errno::EACCES | posix_errno::EPERM => FsError::new(
            FsErrorCode::PermissionDenied,
            format!("{failure}: permission denied"),
            "accessible filesystem permissions",
            format!("errno {raw_errno}"),
            "harness-fs::types::fs_error_from_errno (dsh fs/src/errno.ts:25-27)",
            "check file/directory permissions or adjust target path",
        )
        .with_cause(detail.to_owned()),
        posix_errno::EISDIR => FsError::new(
            FsErrorCode::NotRegularFile,
            format!("{failure}: not a regular file"),
            "regular file target",
            format!("errno {raw_errno} (EISDIR)"),
            "harness-fs::types::fs_error_from_errno (dsh fs/src/errno.ts:28-29)",
            "pass a regular file path instead of a directory",
        )
        .with_cause(detail.to_owned()),
        _ => FsError::new(
            FsErrorCode::IoError,
            format!("{failure}: {detail}"),
            "successful host filesystem operation",
            format!("errno {raw_errno}"),
            "harness-fs::types::fs_error_from_errno (dsh fs/src/errno.ts:30-31)",
            "inspect host I/O condition and retry if transient",
        )
        .with_cause(detail.to_owned()),
    }
}

/// Returns `true` when `err` represents `ENOENT` or `ENOTDIR`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:238`).
pub(crate) fn is_absent_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
    ) || matches!(
        err.raw_os_error(),
        Some(posix_errno::ENOENT | posix_errno::ENOTDIR)
    )
}

/// Returns `true` when `err` represents `EACCES` or `EPERM`
/// (`upstream/dsh/packages/util/file-operations/src/index.ts:239`).
pub(crate) fn is_permission_io_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::PermissionDenied
        || matches!(
            err.raw_os_error(),
            Some(posix_errno::EACCES | posix_errno::EPERM)
        )
}

/// Returns `true` when `err` represents `EEXIST`.
pub(crate) fn is_already_exists_io_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::AlreadyExists || err.raw_os_error() == Some(posix_errno::EEXIST)
}

/// Returns `true` when `err` represents `ENOTDIR`.
pub(crate) fn is_not_dir_io_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotADirectory || err.raw_os_error() == Some(posix_errno::ENOTDIR)
}

/// Check an optional synchronous abort flag, returning `FS_ABORTED` if set.
pub(crate) fn check_aborted(abort: Option<&AtomicBool>, verb: &str) -> Result<(), FsError> {
    if abort.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::SeqCst)) {
        return Err(FsError::new(
            FsErrorCode::Aborted,
            format!("{verb} aborted"),
            "unaborted operation",
            "abort flag set",
            "harness-fs::types::check_aborted (dsh util/file-operations/src/index.ts:253)",
            "retry without cancellation if the operation is still desired",
        ));
    }
    Ok(())
}
