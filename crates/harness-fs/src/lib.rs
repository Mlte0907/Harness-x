//! `harness-fs` — Filesystem capability seam, local host provider (`LocalFileSystem`) with
//! pure-`std` polling watcher (`watch`), execution-host filesystem routing layer (`exec_host`),
//! per-session observation policy (`ObservedStateGate`), pure patch parsing/application
//! (`fs_patch`), ripgrep-backed search (`search`: `glob` / `grep`), `str_replace_editor`
//! (`editor`: `view` / `create` / `str_replace` / `insert`), bounded read windowing/rendering,
//! contextual hunk diffing, and model-facing `read` / `read_image` / `write` / `edit` /
//! `apply_patch` / `glob` / `grep` / `str_replace_editor` tools.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs/src/types.ts:12-238` (`FsTargetKey`, `FsVersion`,
//!     `FsObservation`, `FsTarget`, `FsInfo`, `FsPathInfo`, `FsDirEntry`, `FsWriteIntent`,
//!     `FsWriteOutcome`, `FsWriteBytesOutcome`, `FsEditRequest`, `FsEditOutcome`,
//!     `FsDeleteOutcome`, `FsMoveSourceFailure`, `FsMoveOutcome`, `FS_ERROR_CODES`,
//!     `FsErrorCode`, `FsError`)
//!   - `upstream/dsh/packages/fs/fs/src/errno.ts:18-33` (`fsErrorFromErrno`)
//!   - `upstream/dsh/packages/fs/fs/src/index.ts:111-418` (`FileSystem` abstract seam,
//!     including `watch` `:116-132`, `patchText` `:365-372`, and `moveFile` `:403-418`)
//!   - `upstream/dsh/packages/fs/fs-patch/src/types.ts:1-54` (`PatchHunk`,
//!     `PatchOperation`, `HunkApplyFailure`, `ApplyHunksResult`)
//!   - `upstream/dsh/packages/fs/fs-patch/src/parse.ts:1-175` (`PatchParseError`,
//!     `parsePatch`)
//!   - `upstream/dsh/packages/fs/fs-patch/src/apply.ts:1-116` (`applyHunks`, 4-pass
//!     `seekSequence`, EOF tail semantics, trailing empty-line sentinel retry)
//!   - `upstream/dsh/packages/fs/fs-patch/src/index.ts:1-5` (`fs-patch` exports)
//!   - `upstream/dsh/packages/fs/fs-local/src/index.ts:34-220` (`LocalFileSystem`,
//!     `Config`, `DEFAULT_DIFF_BASIS_MAX_BYTES`, `watch` `:59-77`, ordered per-target
//!     locking, `contains`, `fileUrl`, `patchText` `:199-203`, `moveFile` `:209-217`)
//!   - `upstream/dsh/packages/fs/fs-local/src/fsio.ts:29-174` (`expandHomePrefix`,
//!     `readByteWindow`, `streamWholeText`, sibling staging dir/file naming)
//!   - `upstream/dsh/packages/fs/fs-exec-host/src/index.ts:1-222` (`ExecHostFileOperations`,
//!     `results` schema `:31-57`, `SANDBOX_DENIED`/`SANDBOX_UNAVAILABLE` `:64-73`,
//!     `subject`/`runError` `:78-112`, `UNAVAILABLE_CODES` `:115-118`, `streamText` `:120-141`,
//!     `ExecHostFiles` & `unavailableMessage` `:143-176`, `files(handle)` `:183-221`)
//!   - `upstream/dsh/packages/util/file-operations/src/index.ts:81-196,227-843,861-1012`
//!     (`FileOperationRequest`, `FileOperationInfo`, `FileOperationResults`,
//!     `RegularReadResult`, `SharedFileOperations`, `fileOperations`, `versionOf`, `probe`,
//!     `requireFile`, `writeTarget`, `normalize`, `crlfOf`, `restore`, `SAMPLE_BYTES=8192`,
//!     `decode`, `basis`, `literalEdit`, atomic `publish` with `0o700` staging dir + `0o600`
//!     temp file + `sync_all` + `hard_link`/`rename`, `displayPath`, `resolveTarget` ancestor
//!     realpath walk, chunked UTF-8 `text` step, `patchText` `:975-982`, `moveFile` with
//!     optional `hunks` `:986-1010`)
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
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-image.ts:1-385` & `image-error.ts:1-36`
//!     (`IMAGE_INPUT_ERROR_CODES`, `PNG_SIGNATURE`, `JPEG_SIGNATURE`, `sniffImageMediaType`,
//!     `imageMediaTypeForPath`, `formatImageReadOutput`, `read_image` pre-read gates, bounded
//!     `readBytes`, `saveFailureDetail`, `presentCall`)
//!   - `upstream/dsh/packages/attachment/attachment/src/{types,error}.ts` &
//!     `attachment-local/src/{index,image}.ts` (default image byte/pixel/dimension caps and
//!     `AttachmentError` admission codes)
//!   - `upstream/dsh/packages/fs/tool-fs/src/write.ts:25-153` (`parseWriteArgs`,
//!     `formatWriteOutput`, `write` tool)
//!   - `upstream/dsh/packages/fs/tool-fs/src/edit.ts:19-170` (`parseEditArgs`,
//!     `formatEditOutput`, `edit` tool)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:1-56` (`applyApplyPatchTool`,
//!     `APPLY_PATCH_GUIDANCE`, `APPLY_PATCH_DESCRIPTION`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:1-149`
//!     (`PatchToolValue`, `PatchToolError`, `patchToolValue`, `patchStopped`,
//!     `renderPatch`, `patchPresentationMeta`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:1-47`
//!     (`presentPatchCall`, `presentPatchResult`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:1-88`
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:1-117`
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/preflight.ts:1-159`
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/execute.ts:1-123`
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/index.ts:1-38`
//!   - `upstream/dsh/packages/fs/tool-fs/src/mutation-result.ts:16-23` (`mutationResult`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/diff.ts:10-59` (`DIFF_CONTEXT`, `FileDiff`,
//!     `computeHunkDiffs`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/error.ts:28-41` (`remediateFsError`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25` (`sessionResolveOptions`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/index.ts:50-144` (`Config`, positive-int &
//!     `MAX_TIMER_DELAY_MS` validation, `apply`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:25-453` (`RAW_OUTPUT_MAX_BYTES`,
//!     `SEARCH_TIMEOUT_MS`, `SEARCH_STDERR_MAX_BYTES`, `SEARCH_GRACE_MS`, `SEARCH_META_MAX_BYTES`,
//!     `SearchErrorCode`, `SearchError`, `runRipgrep`, `interpretRipgrep`, `classifySearchRun`,
//!     `withPartialDiagnostics`, `toWorkdirRelative`, `previewLine`, `retainGrepMatches`,
//!     `retainGlobPaths`, `trySaveFormattedResult`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:24-409` (`GLOB_MAX_RESULTS`,
//!     `GLOB_VCS_EXCLUDES`, `parseGlobArgs`, `buildGlobCommand`, `sampleAcrossTopLevel`,
//!     `formatGlobOutput`, `presentGlobCall`, `presentGlobResult`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:23-386` (`GREP_MAX_MATCHES`,
//!     `GREP_MAX_LINE_BYTES`, `validateInclude`, `parseGrepArgs`, `buildGrepCommand`,
//!     `parseGrepMatches`, `formatGrepMatches`, `formatGrepOutput`, `presentGrepCall`,
//!     `presentGrepResult`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:38-192` (`SearchMeta`,
//!     `groupMatchesByFile`, `grepSearchMeta`, `globSearchMeta`, `searchViewFromMeta`)
//!   - `upstream/dsh/packages/util/ripgrep/src/index.ts:15-40` (`resolveRgPath`, `spawnRipgrep`
//!     prepending `--no-config`)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:14-160,180-340,425-429`
//!     (`Omitted`, `RetainedItems`, UTF-8 boundary-safe head preview, surrogate-pair-safe
//!     truncation Rust equivalent)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:18-538`
//!     (`TRUNCATED_MESSAGE`, `DEFAULT_DESCRIPTION`, `maybeTruncate`, `matchOffsets`,
//!     `lineNumbersAt`, `resolveTarget`, `statExisting`, `requiredForCommand`,
//!     `formatFileView`, `listDirectory`, `viewPath`, `createFile`, `replaceInFile`,
//!     `insertInFile`, `presentEditorCall`, `registerStrReplaceEditor`, `Config`, `apply`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all host `std::fs` and `rg` subprocess I/O
//!     isolated inside `harness-fs` / `harness-exec`; `harness-core` keeps zero ambient side
//!     effects, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on `read`,
//!     `read_image`, `write`, `edit`, `apply_patch`, `glob`, `grep`, and `str_replace_editor`,
//!     deny-by-default under `CapabilityGate`, Invariant #2)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `StagingDir`, consuming
//!     `FsWatchHandle::close(self)`, and consuming `LocalSubprocessHandle::close(self)`,
//!     Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-52` & `upstream/blood-guide/traps.txt` (closed
//!     enums making invalid states unrepresentable, `patch/` directory grouping, UTF-8
//!     boundary-safe streaming/truncation)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`) & Known Differences (matching `docs/tasks/M2-batch2.yaml` & `M2-batch3.yaml`)**:
//!   - Synchronous pure-`std` API replaces Node `Promise`/`AsyncIterable`/`AbortSignal`
//!     (`Option<&AtomicBool>` / `Option<Arc<AtomicBool>>` cancellation; `stream_text` returns
//!     a boxed synchronous `Iterator<Item = Result<String, FsError>>`).
//!   - `watch` uses a pure-`std` bounded-interval polling thread (mtime/size/Unix ino+ctime
//!     snapshot diff, default 100 ms, range 10..=60_000 ms) instead of `chokidar`/`notify`,
//!     preserving zero third-party dependencies; base `FileSystem::watch` default checks abort
//!     (`FS_ABORTED`) and rejects with `FS_IO_ERROR`.
//!   - `read_image` uses pure-`std` PNG/JPEG/WebP/GIF container & header dimension parsing
//!     and pure-`std` SHA-256 `attachment_id` generation instead of `sharp`/libvips pixel
//!     re-encoding & automatic downscaling (`ImageAttachmentSink` provides the seam for a
//!     future durable attachment store). `read_image_tool` is exposed independently alongside
//!     `fs_tools`'s 4-tool signature.
//!   - Windows / `win32.ts` path and DACL replacement semantics are not ported.
//!   - `FileOperationHooks` (`util-file-operations` test/native hooks) is omitted.
//!   - `ObservedStateGate` uses an opaque [`FsObservationOwner`] string key rather than JS
//!     `WeakMap<object, ...>` object identity.
//!   - `exec_host` (`M2-014/015/016`) uses a synchronous pure-`std` [`ExecHostFileRunner`]
//!     seam (`own-design`) in place of `ExecHostRegistry.define`/`ExecHostRunner`, a closed
//!     [`ExecHostFsError`] enum (`Fs` / `SandboxUnavailable` / `Uncoded`) for lossless error
//!     classification alongside `FileSystem` trait implementation (`watch` keeps seam default
//!     `FS_IO_ERROR`), and an in-process [`LocalExecHostFileRunner`] (`own-design`) sharing
//!     `local.rs` rules while exec-host daemon/transport/registry and P0 `fs-sandbox`
//!     confinement remain deferred (mutation runs carry the `harness_exec::SandboxExecutionPolicy`
//!     placeholder only).
//!   - `sandbox` escalation fields (`ESCALATION_SCHEMA_FIELDS`, `sandboxPolicy`),
//!     exec-host daemon/transport/registry, and concrete `spillStore` backend are deferred to
//!     subsequent batches; `LocalFileSystemConfig::confined_root` and
//!     `SearchToolContext::confined_root` provide optional containment defense-in-depth prior
//!     to the dedicated P0 `fs-sandbox` batch.
//!   - Packaged `@vscode/ripgrep` is not bundled; `resolve_rg_path` checks explicit config
//!     `rg_path`, then `HARNESS_RG_PATH`, then system `PATH` for `rg`, returning structured
//!     `SearchError` when absent. `fs_tools` keeps its 4-tool signature; `glob`/`grep` are
//!     exposed via `search_tools`, `glob_tool`, and `grep_tool`, and `str_replace_editor`
//!     is exposed independently via `str_replace_editor_tool` (`harness-fs::editor`).
//!   - Contextual hunk diffs use a pure-`std` LCS line diff with prefix/suffix trimming and
//!     bounded DP cell budget instead of npm `diff`'s `structuredPatch` (falls back to a
//!     single hunk over the trimmed changed span when huge).
//!   - `harness-cli` legacy `fs_read`/`fs_write`/`fs_edit` tools remain on `HostCaps` until
//!     the boot-wiring cutover batch.

#![forbid(unsafe_code)]

pub mod diff;
pub mod editor;
pub mod exec_host;
pub mod fs_patch;
pub mod local;
pub mod patch;
pub mod policy;
pub mod read_image;
pub mod read_render;
pub mod seam;
pub mod search;
pub mod tools;
pub mod types;
pub mod watch;

pub use diff::{compute_hunk_diffs, remediate_fs_error, FileDiff, DIFF_CONTEXT};
pub use editor::{
    create_file, dir_entry_type_marker, execute_editor, extract_editor_args,
    format_directory_listing, format_file_view, insert_in_file, is_visible_dir_entry,
    line_numbers_at, match_offsets, maybe_truncate, parse_editor_args_json, present_editor_call,
    replace_in_file, required_for_command, resolve_editor_target, str_replace_editor_tool,
    view_path, DirectoryListingRow, EditorArgs, EditorCallDiff, EditorCallView, EditorCommand,
    EditorConfig, EditorDiagnostic, EditorError, EditorLocation, NullableArg, DEFAULT_DESCRIPTION,
    DEFAULT_MAX_OUTPUT_CHARS, EDITOR_PARAMETERS_SCHEMA, MAX_SAFE_INTEGER, TRUNCATED_MESSAGE,
};
pub use exec_host::{
    bounded_read_bytes_limit, exec_host_path_of, fits_message_text, is_unavailable_code,
    map_run_error, message_text_capacity, request_subject, stream_chunk_length,
    ExecHostDiagnostic, ExecHostErrorRef, ExecHostFileOperations, ExecHostFileRunner,
    ExecHostFileSystem, ExecHostFiles, ExecHostFsError, ExecHostHandle, ExecHostLimits,
    ExecHostReadRegularOptions, ExecHostRemoteFailure, ExecHostRunError, ExecHostRunOptions,
    FileOperationInfo, FileOperationListEntry, FileOperationLoadDestination, FileOperationOp,
    FileOperationReadRegular, FileOperationRequest, FileOperationResult, FileOperationWriteContent,
    LocalExecHostFileRunner, RegularReadResult, EXEC_HOST_MESSAGE_MARGIN_BYTES,
    EXEC_HOST_RUN_FAILED, EXEC_HOST_STREAM_MAX_CHUNK_BYTES, SANDBOX_DENIED, SANDBOX_UNAVAILABLE,
    UNAVAILABLE_CODES,
};
pub use fs_patch::{
    apply_hunks, parse_patch, ApplyHunksResult, HunkApplyFailure, HunkFailureStage, PatchHunk,
    PatchOperation, PatchParseError,
};
pub use local::{
    expand_home_prefix, expand_home_prefix_with, LocalFileSystem, LocalFileSystemConfig,
    DEFAULT_DIFF_BASIS_MAX_BYTES, TEXT_NUL_SAMPLE_BYTES,
};
pub use patch::{
    apply_patch_tool, commit_patch, destination_intent, execute_patch, mutation_targets,
    patch_failure, patch_presentation_meta, patch_stopped, patch_tool_value, plan_patch,
    preflight_patch, present_patch_call, present_patch_result, render_patch, source_intent,
    PatchCallPreview, PatchExecutionReport, PatchExecutionRequest, PatchFailure, PatchFailureCode,
    PatchFileChange, PatchLocation, PatchOperationKind, PatchOperationOutcome,
    PatchOperationRecord, PatchPlan, PatchPresentationMeta, PatchRefusal, PatchResultPreview,
    PatchToolError, PatchToolOperation, PatchToolOperationStatus, PatchToolValue, PlannedOperation,
    PlannedOperationKind, APPLY_PATCH_DESCRIPTION, APPLY_PATCH_GUIDANCE,
};
pub use policy::{FsObservationOwner, ObservedStateGate};
pub use read_image::{
    execute_read_image, format_image_read_output, image_media_type_for_path,
    parse_image_dimensions, path_basename, path_extname, present_read_image_call, read_image_tool,
    sha256_attachment_id, sniff_image_media_type, ImageAttachmentSaveInput, ImageAttachmentSink,
    ImageDimensions, ImageLimits, ImageMediaType, ImageReadError, ImageReadErrorCode,
    ImageReadMetadata, ImageReadOutcome, ImageRouteCapability, ReadImageCallView, ReadImageContext,
    DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_IMAGE_DIMENSION, DEFAULT_MAX_IMAGE_PIXELS,
    DEFAULT_MAX_MESSAGE_IMAGE_BYTES, IMAGE_INPUT_ERROR_CODES, JPEG_SIGNATURE, PNG_SIGNATURE,
};
pub use read_render::{
    build_window, format_read_output, FileReadOutcome, FileTextLine, ReadToolCaps, ReadWindow,
    WindowResult, READ_LIMIT, READ_MAX_BYTES, READ_MAX_LINE_LENGTH, STREAM_MIN_SIZE,
};
pub use seam::{FileSystem, TextChunkStream};
pub use search::{
    build_glob_command, build_grep_command, classify_search_run, execute_glob, execute_grep,
    format_glob_output, format_grep_matches, format_grep_output, format_retained_grep,
    glob_card_page, glob_description, glob_search_meta, glob_tool, grep_description,
    grep_search_meta, grep_tool, group_matches_by_file, interpret_ripgrep, parse_glob_args,
    parse_grep_args, parse_grep_matches, present_glob_call, present_glob_result, present_grep_call,
    present_grep_result, preview_line, render_glob_paths, resolve_rg_path, resolve_rg_path_with,
    retain_glob_paths, retain_grep_matches, run_ripgrep, sample_across_top_level,
    search_tools, search_view_from_json, search_view_from_meta, stderr_excerpt,
    to_workdir_relative, try_save_formatted_result, validate_include, with_partial_diagnostics,
    GenericCallView, GlobInput, GlobSample, GlobToolCaps, GlobToolOutcome, GrepInput, GrepMatch,
    GrepToolCaps, GrepToolOutcome, Omitted, RetainedItems, RipgrepOutcome, RipgrepRun,
    RunRipgrepRequest, SearchError, SearchErrorCode, SearchFileMatches, SearchLineMatch,
    SearchMeta, SearchResultView, SearchRunOutcome, SearchToolConfig, SearchToolContext, SpillRef,
    SpillStoreSeam, GLOB_GUIDANCE, GLOB_GUIDANCE_ORDER, GLOB_GUIDANCE_RETIREMENT, GLOB_MAX_RESULTS,
    GLOB_PARAMETERS_SCHEMA, GLOB_VCS_EXCLUDES, GREP_GUIDANCE, GREP_GUIDANCE_ORDER,
    GREP_GUIDANCE_RETIREMENT, GREP_MAX_LINE_BYTES, GREP_MAX_MATCHES, GREP_PARAMETERS_SCHEMA,
    PARTIAL_SEARCH_NOTE, RAW_OUTPUT_MAX_BYTES, RG_PATH_ENV, SEARCH_ERROR_CODES, SEARCH_GRACE_MS,
    SEARCH_META_MAX_BYTES, SEARCH_STDERR_MAX_BYTES, SEARCH_TIMEOUT_MS,
};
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
pub use watch::{
    validate_watch_poll_interval_ms, FsWatchCallback, FsWatchCloser, FsWatchEvent, FsWatchHandle,
    DEFAULT_WATCH_POLL_INTERVAL_MS, MAX_WATCH_POLL_INTERVAL_MS, MIN_WATCH_POLL_INTERVAL_MS,
};
