//! `harness-fs` — Filesystem capability seam, local host provider (`LocalFileSystem`),
//! per-session observation policy (`ObservedStateGate`), bounded read windowing/rendering,
//! contextual hunk diffing, and model-facing `read` / `write` / `edit` tools.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs/src/types.ts:12-238` (`FsTargetKey`, `FsVersion`,
//!     `FsObservation`, `FsTarget`, `FsInfo`, `FsPathInfo`, `FsDirEntry`, `FsWriteIntent`,
//!     `FsWriteOutcome`, `FsWriteBytesOutcome`, `FsEditRequest`, `FsEditOutcome`,
//!     `FsDeleteOutcome`, `FsMoveSourceFailure`, `FsMoveOutcome`, `FS_ERROR_CODES`,
//!     `FsErrorCode`, `FsError`)
//!   - `upstream/dsh/packages/fs/fs/src/errno.ts:18-33` (`fsErrorFromErrno`)
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:111-418` (`FileSystem` abstract seam)
//!   - `upstream/dsh/packages/fs/fs-local/src/index.ts:34-220` (`LocalFileSystem`,
//!     `Config`, `DEFAULT_DIFF_BASIS_MAX_BYTES`, ordered per-target locking, `contains`,
//!     `fileUrl`, `moveFile` same-target guard)
//!   - `upstream/dsh/packages/fs/fs-local/src/fsio.ts:29-174` (`expandHomePrefix`,
//!     `readByteWindow`, `streamWholeText`, sibling staging dir/file naming)
//!   - `upstream/dsh/packages/util/file-operations/src/index.ts:227-843,914-995`
//!     (`versionOf`, `probe`, `requireFile`, `writeTarget`, `normalize`, `crlfOf`,
//!     `restore`, `SAMPLE_BYTES=8192`, `decode`, `basis`, `literalEdit`, atomic `publish`
//!     with `0o700` staging dir + `0o600` temp file + `sync_all` + `hard_link`/`rename`,
//!     `displayPath`, `resolveTarget` ancestor realpath walk, chunked UTF-8 `text` step)
//!   - `upstream/dsh/packages/fs/fs-observation-policy/src/types.ts:1-29`
//!     (`FsObservationActor`)
//!   - `upstream/dsh/packages/fs/fs-observation-policy/src/index.ts:20-141`
//!     (`ObservedStateGate`: `writeIntent`, `editIntent`, `deleteIntent`, `requirePresent`,
//!     `observe`, `clear`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read.ts:15-227` (`READ_LIMIT`,
//!     `STREAM_MIN_SIZE`, `ReadToolCaps`, `parseReadArgs`, `read` tool)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-render.ts:11-187`
//!     (`READ_MAX_LINE_LENGTH`, `READ_MAX_BYTES`, `ReadWindow`, `FileTextLine`,
//!     `WindowResult`, `FileReadOutcome`, `buildWindow`, `formatReadOutput`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-target.ts:19-53`
//!     (`requireRegularReadTarget`, `resolveRegularReadTarget`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/write.ts:25-153` (`parseWriteArgs`,
//!     `formatWriteOutput`, `write` tool)
//!   - `upstream/dsh/packages/fs/tool-fs/src/edit.ts:19-170` (`parseEditArgs`,
//!     `formatEditOutput`, `edit` tool)
//!   - `upstream/dsh/packages/fs/tool-fs/src/mutation-result.ts:16-23` (`mutationResult`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/diff.ts:10-59` (`DIFF_CONTEXT`, `FileDiff`,
//!     `computeHunkDiffs`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/error.ts:28-41` (`remediateFsError`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25` (`sessionResolveOptions`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all host `std::fs` I/O isolated inside
//!     `harness-fs`; `harness-core` keeps zero ambient side effects, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on `read`,
//!     `write`, and `edit`, deny-by-default under `CapabilityGate`, Invariant #2)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `StagingDir` consuming
//!     `commit_link(self)` / `commit_rename(self)` / `abort(self)`, Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-46` & `upstream/blood-guide/traps.txt` (closed
//!     enums making invalid states unrepresentable, UTF-8 boundary-safe streaming/truncation)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`) & Known Differences (matching `docs/tasks/M2-batch2.yaml`)**:
//!   - Synchronous pure-`std` API replaces Node `Promise`/`AsyncIterable`/`AbortSignal`
//!     (`Option<&AtomicBool>` / `Option<Arc<AtomicBool>>` cancellation; `stream_text` returns
//!     a boxed synchronous `Iterator<Item = Result<String, FsError>>`).
//!   - `watch` (chokidar) and `patch_text` (`fs-patch` / `apply_patch`) are deferred to
//!     subsequent batches; the trait defaults return explicit unsupported `FS_IO_ERROR`
//!     (and `FS_ABORTED` if cancelled), matching upstream's default `watch` rejection.
//!   - Windows / `win32.ts` path and DACL replacement semantics are not ported.
//!   - `FileOperationHooks` (`util-file-operations` test/native hooks) is omitted.
//!   - `ObservedStateGate` uses an opaque [`FsObservationOwner`] string key rather than JS
//!     `WeakMap<object, ...>` object identity.
//!   - `apply_patch`, `read_image`, `sandbox` escalation fields, and `exec-host` routing are
//!     deferred; `LocalFileSystemConfig::confined_root` provides optional containment guard
//!     defense-in-depth prior to the dedicated `fs-sandbox` batch.
//!   - Contextual hunk diffs use a pure-`std` LCS line diff with prefix/suffix trimming and
//!     bounded DP cell budget instead of npm `diff`'s `structuredPatch` (falls back to a
//!     single hunk over the trimmed changed span when huge).
//!   - `harness-cli` legacy `fs_read`/`fs_write`/`fs_edit` tools remain on `HostCaps` until
//!     the boot-wiring cutover batch.

pub mod diff;
pub mod local;
pub mod policy;
pub mod read_render;
pub mod seam;
pub mod tools;
pub mod types;

pub use diff::{compute_hunk_diffs, remediate_fs_error, FileDiff, DIFF_CONTEXT};
pub use local::{
    expand_home_prefix, expand_home_prefix_with, LocalFileSystem, LocalFileSystemConfig,
    DEFAULT_DIFF_BASIS_MAX_BYTES, TEXT_NUL_SAMPLE_BYTES,
};
pub use policy::{FsObservationOwner, ObservedStateGate};
pub use read_render::{
    build_window, format_read_output, FileReadOutcome, FileTextLine, ReadToolCaps, ReadWindow,
    WindowResult, READ_LIMIT, READ_MAX_BYTES, READ_MAX_LINE_LENGTH, STREAM_MIN_SIZE,
};
pub use seam::{FileSystem, TextChunkStream};
pub use tools::{
    edit_tool, execute_edit, execute_read, execute_write, format_edit_output, format_write_output,
    fs_tools, parse_edit_args, parse_read_args, parse_write_args, read_tool, write_tool, EditInput,
    EditToolOutcome, FsToolContext, OwnerFn, ReadInput, ReadToolOutcome, SessionCwdFn, WriteInput,
    WriteToolOutcome,
};
pub use types::{
    fs_error_from_errno, fs_error_from_io, posix_errno, FsByteRange, FsDeleteOutcome, FsDirEntry,
    FsEditOutcome, FsEditRequest, FsEntryType, FsError, FsErrorCode, FsInfo, FsMoveOptions,
    FsMoveOutcome, FsMoveSourceFailure, FsMoveSourceRemoval, FsObservation, FsPathEntryType,
    FsPathInfo, FsResolveOptions, FsTarget, FsTargetKey, FsVersion, FsWriteBytesOutcome,
    FsWriteIntent, FsWriteOperation, FsWriteOutcome, FS_ERROR_CODES,
};
