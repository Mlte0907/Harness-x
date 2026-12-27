//! Filesystem capability seam (`FileSystem` trait).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:111-418` (`FileSystem` abstract service:
//!     `watch`, `resolve`, `processPath`, `processPathFromHostPath`, `fileUrl`, `contains`,
//!     `stat`, `lstat`, `readText`, `streamText`, `readBytes`, `readByteRange`, `listDir`,
//!     `writeText`, `writeBytes`, `editText`, `patchText`, `deleteFile`, `moveFile`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (narrow capability seam isolating host I/O
//!     inside providers so `harness-core` keeps zero ambient side effects, Invariant #3)
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` trait (`Send + Sync`) replacing Node `Promise`/`AsyncIterable`/
//!     `AbortSignal`. `stream_text` yields a boxed synchronous `Iterator<Item = Result<String, FsError>>`.
//!   - `watch` and `patch_text` default to explicit unsupported `FsError` (`FS_IO_ERROR`)
//!     until their dedicated batches (`watch` / `fs-patch`), matching DSH's default `watch`
//!     rejection (`index.ts:126-131`).

use std::sync::atomic::AtomicBool;

use crate::types::{
    check_aborted, FsByteRange, FsDeleteOutcome, FsDirEntry, FsEditOutcome, FsEditRequest,
    FsError, FsErrorCode, FsInfo, FsMoveOptions, FsMoveOutcome, FsPathInfo, FsResolveOptions,
    FsTarget, FsVersion, FsWriteBytesOutcome, FsWriteIntent, FsWriteOutcome,
};

/// Boxed synchronous decoded UTF-8 text chunk stream returned by [`FileSystem::stream_text`].
pub type TextChunkStream = Box<dyn Iterator<Item = Result<String, FsError>> + Send>;

/// Abstract filesystem provider for one execution world
/// (`upstream/dsh/packages/fs/fs/src/index.ts:111-418`).
///
/// Targets preserve identity across aliases (`target_key`), text reads enforce UTF-8 +
/// binary rejection, listings are stable and content-free, and single-file mutations are
/// atomic with optional version/creation guards.
pub trait FileSystem: Send + Sync {
    /// Resolve a model/plugin-supplied path into a stable [`FsTarget`].
    fn resolve(&self, path: &str, opts: &FsResolveOptions) -> Result<FsTarget, FsError>;

    /// Return the canonical absolute path a subprocess in this execution world can open.
    fn process_path(&self, target: &FsTarget) -> String;

    /// Map an absolute host path into this execution world when both identify the same file.
    ///
    /// Base default exposes no mapping (`index.ts:173-176`).
    fn process_path_from_host_path(&self, _host_path: &str) -> Option<String> {
        None
    }

    /// Return the canonical `file:` URI for `target` in this execution world.
    fn file_url(&self, target: &FsTarget) -> String;

    /// Test canonical containment: `true` when `child` is `parent` or a descendant of it.
    fn contains(&self, parent: &FsTarget, child: &FsTarget) -> bool;

    /// Return target metadata (following symlinks), or `None` when absent.
    fn stat(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Option<FsInfo>, FsError>;

    /// Return path metadata without following a final symlink component, or `None` when absent.
    fn lstat(&self, path: &str, opts: &FsResolveOptions) -> Result<Option<FsPathInfo>, FsError>;

    /// Read the whole regular UTF-8 text file as a decoded string.
    fn read_text(&self, target: &FsTarget, abort: Option<&AtomicBool>) -> Result<String, FsError>;

    /// Stream the whole regular UTF-8 text file as decoded text chunks with cross-chunk
    /// UTF-8 validation and leading-sample NUL rejection.
    fn stream_text(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<TextChunkStream, FsError>;

    /// Read the whole regular file as raw bytes up to `max_bytes` inclusive (`FS_TOO_LARGE`
    /// if the file exceeds `max_bytes`).
    fn read_bytes(
        &self,
        target: &FsTarget,
        max_bytes: usize,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError>;

    /// Read the raw byte window `[offset, offset + length)` of a regular file without
    /// buffering the whole file.
    fn read_byte_range(
        &self,
        target: &FsTarget,
        range: FsByteRange,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<u8>, FsError>;

    /// List direct children of a directory in stable name order without reading file contents.
    fn list_dir(
        &self,
        target: &FsTarget,
        abort: Option<&AtomicBool>,
    ) -> Result<Vec<FsDirEntry>, FsError>;

    /// Atomically create or replace UTF-8 text with optional guarded write intent.
    fn write_text(
        &self,
        target: &FsTarget,
        content: &str,
        expected: Option<&FsWriteIntent>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsWriteOutcome, FsError>;

    /// Atomically create or replace verbatim bytes with optional guarded write intent.
    ///
    /// Base default rejects with `FS_IO_ERROR` (`index.ts:327-335`).
    fn write_bytes(
        &self,
        _target: &FsTarget,
        _data: &[u8],
        _expected: Option<&FsWriteIntent>,
        _abort: Option<&AtomicBool>,
    ) -> Result<FsWriteBytesOutcome, FsError> {
        Err(FsError::new(
            FsErrorCode::IoError,
            "This filesystem provider cannot write bytes.",
            "a provider implementing write_bytes",
            "default FileSystem::write_bytes",
            "harness-fs::seam::FileSystem::write_bytes (dsh fs/src/index.ts:327-335)",
            "use a provider such as LocalFileSystem that supports raw byte writes",
        ))
    }

    /// Atomically apply a literal text replacement under an optional version guard.
    fn edit_text(
        &self,
        target: &FsTarget,
        edit: &FsEditRequest,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError>;

    /// Remove a regular file under an optional version guard.
    fn delete_file(
        &self,
        target: &FsTarget,
        expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsDeleteOutcome, FsError>;

    /// Publish source text at destination and remove the source under ordered locks.
    fn move_file(
        &self,
        source: &FsTarget,
        destination: &FsTarget,
        options: &FsMoveOptions,
        abort: Option<&AtomicBool>,
    ) -> Result<FsMoveOutcome, FsError>;

    /// Deferred watch seam (`index.ts:126-131`): checks abort, then reports unsupported.
    fn watch(&self, _target: &FsTarget, abort: Option<&AtomicBool>) -> Result<(), FsError> {
        check_aborted(abort, "watch")?;
        Err(FsError::new(
            FsErrorCode::IoError,
            "Filesystem watching is not supported by this provider.",
            "a filesystem provider implementing watch",
            "watch deferred to a later M2 batch",
            "harness-fs::seam::FileSystem::watch (dsh fs/src/index.ts:126-131)",
            "poll stat/list_dir or wait for the watch batch",
        ))
    }

    /// Deferred patch seam (`index.ts:365-372`): checks abort, then reports unsupported until
    /// `fs-patch` batch lands.
    fn patch_text(
        &self,
        _target: &FsTarget,
        _expected: Option<&FsVersion>,
        abort: Option<&AtomicBool>,
    ) -> Result<FsEditOutcome, FsError> {
        check_aborted(abort, "patch")?;
        Err(FsError::new(
            FsErrorCode::IoError,
            "Patch application is not supported in this batch (deferred to fs-patch).",
            "fs-patch provider support",
            "patch_text deferred to fs-patch batch",
            "harness-fs::seam::FileSystem::patch_text (dsh fs/src/index.ts:365-372)",
            "use edit_text or write_text until the fs-patch batch lands",
        ))
    }
}
