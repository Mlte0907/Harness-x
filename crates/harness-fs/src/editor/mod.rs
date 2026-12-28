//! `harness-fs::editor` — Model-facing `str_replace_editor` tool (`view`, `create`,
//! `str_replace`, `insert`) over the [`crate::FileSystem`] seam and optional
//! [`crate::ObservedStateGate`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:18-538`
//!     (`TRUNCATED_MESSAGE`, `DEFAULT_DESCRIPTION`, `maybeTruncate`, `codepointCompare`,
//!     `matchOffsets`, `lineNumbersAt`, `resolveTarget`, `statExisting`,
//!     `requiredForCommand`, `formatFileView`, `listDirectory`, `viewPath`, `createFile`,
//!     `replaceInFile`, `insertInFile`, `presentEditorCall`, `registerStrReplaceEditor`,
//!     `Config`, `apply`)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:425-429`
//!     (`truncateWithoutSplittingSurrogatePair` UTF-8 boundary-safe Rust equivalent)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all filesystem I/O isolated behind
//!     `FileSystem` seam; zero ambient side effects in `harness-core`, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on
//!     `str_replace_editor`, deny-by-default under `CapabilityGate`, Invariant #2)
//!   - `upstream/blood-guide/style.txt:36-52` (grouped `editor/` module; closed enums
//!     `EditorCommand`, `NullableArg`, `EditorCallView`, `EditorError`)
//!   - `upstream/blood-guide/traps.txt` (UTF-8 char-boundary safe clipping)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` API over [`crate::FsToolContext`] replacing async Node
//!     `Promise`/`AbortSignal` and Cordis `fs/write-intent` / `fs/edit-intent` waterfalls.
//!   - `MutationPolicy` / `sandboxPolicy` (`fs-sandbox`, P0 security) is deferred to the
//!     dedicated sandbox batch; `FsToolContext` does not carry `confined_root` (optional
//!     `LocalFileSystemConfig::confined_root` still enforces containment via `ctx.fs`).
//!   - `maybe_truncate` counts Rust Unicode scalar values (`char`) on UTF-8 character
//!     boundaries rather than JS UTF-16 code units (identical for ASCII/BMP; astral-plane
//!     characters count as 1 `char`, matching `harness-fs::read_render::truncate_line`).
//!   - `fs_tools(FsToolContext)` retains its 4-tool signature; `str_replace_editor_tool` is
//!     exposed independently.

pub mod core;
pub mod present;
pub mod tool;

pub use core::{
    dir_entry_type_marker, format_directory_listing, format_file_view, is_visible_dir_entry,
    line_numbers_at, match_offsets, maybe_truncate, required_for_command, DirectoryListingRow,
    EditorCommand, EditorConfig, EditorDiagnostic, EditorError, NullableArg, DEFAULT_DESCRIPTION,
    DEFAULT_MAX_OUTPUT_CHARS, EDITOR_PARAMETERS_SCHEMA, MAX_SAFE_INTEGER, TRUNCATED_MESSAGE,
};
pub use present::{
    present_editor_call, EditorArgs, EditorCallDiff, EditorCallView, EditorLocation,
};
pub use tool::{
    create_file, execute_editor, extract_editor_args, insert_in_file, parse_editor_args_json,
    replace_in_file, resolve_editor_target, str_replace_editor_tool, view_path,
};
