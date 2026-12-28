//! Pure logic for `str_replace_editor` (M2-009): canonical descriptions, configuration
//! validation, UTF-8 boundary-safe output clipping, non-overlapping match offset and line
//! number computation, `cat -n` file view formatting with `view_range` validation,
//! depth-2 directory listing filtering/sorting/rendering, and command parameter validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:18-32`
//!     (`TRUNCATED_MESSAGE`, `DEFAULT_DESCRIPTION`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:34-67`
//!     (`maybeTruncate`, `codepointCompare`, `matchOffsets`, `lineNumbersAt`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:126-186`
//!     (`requiredForCommand`, `formatFileView`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:188-217`
//!     (directory listing filter, `d`/`f`/`?` marker, codepoint path sort, header/clipping)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:438-484`
//!     (`EDITOR_PARAMETERS_SCHEMA`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:513-538`
//!     (`Config` defaults and `apply` positive safe integer + non-empty description checks)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:425-429`
//!     (`truncateWithoutSplittingSurrogatePair` UTF-8 char-boundary Rust equivalent)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `EditorCommand`, `NullableArg`,
//!     `EditorError` making invalid argument states unrepresentable)
//!   - `upstream/blood-guide/traps.txt` (UTF-8 char-boundary safe slicing, overflow-safe
//!     range bounds)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured `code` + `expected` + `found`
//!     + `location` + `fix_hint` on every error)
//! - **Own design (`own-design`)**:
//!   - `maybe_truncate` counts Unicode scalar values (`char`) via `char_indices()` so cuts
//!     always land on valid UTF-8 character boundaries (identical to JS UTF-16 code units
//!     for ASCII and BMP characters; astral-plane chars such as emoji count as 1 `char`,
//!     matching `harness-fs::read_render::truncate_line`).

use std::fmt;

use harness_core::{ToolErrorInfo, ToolFailure};
use harness_types::{ErrorCode, HarnessError};

use crate::types::{FsEntryType, FsError};

/// Default maximum returned view characters before clipping
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:520,528`).
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 16_000;

/// Maximum IEEE-754 safe integer (`Number.MAX_SAFE_INTEGER = 2^53 - 1`), mirroring
/// `Number.isSafeInteger` in `index.ts:531`.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Suffix appended when `view` output exceeds `max_output_chars`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:18`).
pub const TRUNCATED_MESSAGE: &str = "<response clipped><NOTE>To save on context only part of this file has been shown to you. You should retry this tool after you have searched inside the file with `grep -n` in order to find the line numbers of what you are looking for.</NOTE>";

/// Canonical model-facing tool description
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:20-32`).
pub const DEFAULT_DESCRIPTION: &str = "\
Custom editing tool for viewing, creating and editing files
* State is persistent across command calls and discussions with the user
* If `path` is a file, `view` displays the result of applying `cat -n`. If `path` is a directory, `view` lists non-hidden files and directories up to 2 levels deep
* The `create` command cannot be used if the specified `path` already exists as a file
* If a `command` generates a long output, it will be truncated and marked with `<response clipped>`
* A null placeholder for a parameter unused by the selected command is treated as omitted. Required parameters still need values; omit `str_replace.new_str` rather than setting it to null when deleting a match

Notes for using the `str_replace` command:
* The `old_str` parameter should match EXACTLY one or more consecutive lines from the original file. Be mindful of whitespaces!
* If the `old_str` parameter is not unique in the file, the replacement will not be performed. Make sure to include enough context in `old_str` to make it unique
* The `new_str` parameter should contain the edited lines that should replace the `old_str`";

/// Canonical JSON parameter schema for `str_replace_editor`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:438-484`).
pub const EDITOR_PARAMETERS_SCHEMA: &str = r#"{"type":"object","properties":{"command":{"type":"string","enum":["view","create","str_replace","insert"],"description":"The commands to run. Allowed options are: `view`, `create`, `str_replace`, `insert`."},"path":{"type":"string","description":"Absolute path to file or directory, e.g. `/repo/file.py` or `/repo`."},"file_text":{"oneOf":[{"type":"string"},{"type":"null"}],"description":"Required string parameter of `create` command, with the content of the file to be created. A null placeholder is treated as omitted by commands that do not use this parameter."},"insert_line":{"oneOf":[{"type":"integer"},{"type":"null"}],"description":"Required integer parameter of `insert` command. The `new_str` will be inserted AFTER the line `insert_line` of `path`. A null placeholder is treated as omitted by commands that do not use this parameter."},"new_str":{"oneOf":[{"type":"string"},{"type":"null"}],"description":"Optional string parameter of `str_replace` command containing the new string (if omitted, no string will be added). Required string parameter of `insert` command containing the string to insert. A null placeholder is accepted only by commands that do not use this parameter."},"old_str":{"oneOf":[{"type":"string"},{"type":"null"}],"description":"Required string parameter of `str_replace` command containing the string in `path` to replace. A null placeholder is treated as omitted by commands that do not use this parameter."},"view_range":{"oneOf":[{"type":"array","items":{"type":"integer"}},{"type":"null"}],"description":"Optional parameter of `view` command when `path` points to a file. If omitted or null, the full file is shown. If provided, the file will be shown in the indicated line number range, e.g. [11, 12] will show lines 11 and 12. Indexing at 1 to start. Setting `[start_line, -1]` shows all lines from `start_line` to the end of the file."}},"required":["command","path"]}"#;

/// Supported `str_replace_editor` commands
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:442`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EditorCommand {
    View,
    Create,
    StrReplace,
    Insert,
}

impl EditorCommand {
    /// Exact wire command name matching DSH `command` enum.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::View => "view",
            Self::Create => "create",
            Self::StrReplace => "str_replace",
            Self::Insert => "insert",
        }
    }

    /// Parse a wire command name into [`EditorCommand`].
    pub fn from_cmd_str(raw: &str) -> Option<Self> {
        match raw {
            "view" => Some(Self::View),
            "create" => Some(Self::Create),
            "str_replace" => Some(Self::StrReplace),
            "insert" => Some(Self::Insert),
            _ => None,
        }
    }
}

impl fmt::Display for EditorCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Tri-state parameter representation preserving the distinction between omitted and
/// explicit JSON `null` (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:288-292`).
///
/// Closed enum per Blood `style.txt:36-46`: `str_replace.new_str` rejects `Null` while
/// treating `Omitted` as `""`, whereas other optional parameters treat `Null` as omitted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NullableArg<T> {
    /// Parameter key was absent from the argument object.
    #[default]
    Omitted,
    /// Parameter key was explicitly set to JSON `null`.
    Null,
    /// Parameter key carried a typed non-null value.
    Value(T),
}

impl<T> NullableArg<T> {
    /// Convert `Omitted` and `Null` to `None`, returning `Some(&T)` only for `Value`.
    pub fn as_option(&self) -> Option<&T> {
        match self {
            Self::Value(v) => Some(v),
            Self::Omitted | Self::Null => None,
        }
    }

    /// Returns `true` only when explicitly `Null`.
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

impl NullableArg<String> {
    /// Borrow `&str` when `Value`, or `None` when `Omitted` / `Null`.
    pub fn as_deref_str(&self) -> Option<&str> {
        match self {
            Self::Value(s) => Some(s.as_str()),
            Self::Omitted | Self::Null => None,
        }
    }
}

/// Configuration for `str_replace_editor`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:513-538`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorConfig {
    /// Maximum returned view characters before clipping (default `16_000`).
    pub max_output_chars: usize,
    /// Model-facing tool description (default [`DEFAULT_DESCRIPTION`]).
    pub description: String,
}

impl Default for EditorConfig {
    fn default() -> Self {
        Self {
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
            description: DEFAULT_DESCRIPTION.to_owned(),
        }
    }
}

impl EditorConfig {
    /// Override `max_output_chars`.
    pub fn with_max_output_chars(mut self, max_output_chars: usize) -> Self {
        self.max_output_chars = max_output_chars;
        self
    }

    /// Override model-facing `description`.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = description.into();
        self
    }

    /// Validate `max_output_chars` (positive safe integer) and non-empty `description`
    /// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:531-536`).
    pub fn validate(&self) -> Result<(), EditorError> {
        if self.max_output_chars == 0 || (self.max_output_chars as u64) > MAX_SAFE_INTEGER {
            return Err(EditorError::Config(EditorDiagnostic::new(
                ErrorCode::InvalidInput,
                "INVALID_CONFIG",
                "tool-str-replace-editor: maxOutputChars must be a positive safe integer",
                format!("1 <= max_output_chars <= {MAX_SAFE_INTEGER}"),
                self.max_output_chars.to_string(),
                "harness-fs::editor::core::EditorConfig::validate (dsh tool-str-replace-editor/src/index.ts:531-533)",
                "set max_output_chars to a positive safe integer (e.g. 16000)",
            )));
        }
        if self.description.trim().is_empty() {
            return Err(EditorError::Config(EditorDiagnostic::new(
                ErrorCode::InvalidInput,
                "INVALID_CONFIG",
                "tool-str-replace-editor: description must be non-empty",
                "non-empty non-whitespace tool description",
                "empty or whitespace-only description",
                "harness-fs::editor::core::EditorConfig::validate (dsh tool-str-replace-editor/src/index.ts:534-536)",
                "provide a non-empty description or keep EditorConfig::default()",
            )));
        }
        Ok(())
    }
}

/// Structured machine-readable diagnostic for argument or config validation failures
/// (AGENTS §6: `code` + `expected` + `found` + `location` + `fix_hint` alongside DSH `message`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorDiagnostic {
    /// Workspace error code registry entry (`harness_types::ErrorCode`).
    pub code: ErrorCode,
    /// Stable wire error code (`"INVALID_ARGS"` or `"INVALID_CONFIG"`).
    pub wire_code: &'static str,
    /// Exact DSH-compatible diagnostic message.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid input or state.
    pub found: String,
    /// Crate/module symbol and upstream DSH location.
    pub location: String,
    /// Actionable remediation hint for agents/callers.
    pub fix_hint: String,
}

impl EditorDiagnostic {
    /// Construct a fully structured [`EditorDiagnostic`].
    pub fn new(
        code: ErrorCode,
        wire_code: &'static str,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self {
            code,
            wire_code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code,
            self.expected.clone(),
            format!("[{}] {}: {}", self.wire_code, self.message, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }

    /// Convert into a [`ToolFailure`] carrying `ToolErrorInfo("ToolArgsError", "INVALID_ARGS")`.
    pub fn to_tool_failure(&self) -> ToolFailure {
        ToolFailure::with_info(
            self.message.clone(),
            ToolErrorInfo::new("ToolArgsError", self.wire_code),
        )
    }
}

impl fmt::Display for EditorDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.wire_code,
            self.message,
            self.expected,
            self.found,
            self.location,
            self.fix_hint
        )
    }
}

/// Closed structured error enum for `harness-fs::editor` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorError {
    /// Invalid plugin/tool configuration (`EditorConfig::validate`).
    Config(EditorDiagnostic),
    /// Invalid tool arguments (`ToolArgsError` / `INVALID_ARGS`).
    Args(EditorDiagnostic),
    /// Filesystem or policy failure (`FsError` / `FS_*`).
    Fs(FsError),
}

impl EditorError {
    /// Convenience constructor for a structured `ToolArgsError` (`INVALID_ARGS`).
    pub fn args(
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        Self::Args(EditorDiagnostic::new(
            ErrorCode::InvalidInput,
            "INVALID_ARGS",
            message,
            expected,
            found,
            location,
            fix_hint,
        ))
    }

    /// Borrow the model-facing diagnostic message.
    pub fn message(&self) -> &str {
        match self {
            Self::Config(d) | Self::Args(d) => &d.message,
            Self::Fs(e) => &e.message,
        }
    }

    /// Return the stable wire error code (`"INVALID_ARGS"`, `"INVALID_CONFIG"`, or `"FS_*"`).
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::Config(d) | Self::Args(d) => d.wire_code,
            Self::Fs(e) => e.code.as_str(),
        }
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        match self {
            Self::Config(d) | Self::Args(d) => d.to_harness_error(),
            Self::Fs(e) => e.to_harness_error(),
        }
    }

    /// Convert into a [`ToolFailure`] with canonical DSH [`ToolErrorInfo`].
    pub fn to_tool_failure(&self) -> ToolFailure {
        match self {
            Self::Config(d) | Self::Args(d) => d.to_tool_failure(),
            Self::Fs(err) => {
                let mut info = ToolErrorInfo::new("FsError", err.code.as_str());
                if let Some(ref cause) = err.cause {
                    info = info.with_reason(cause.clone());
                }
                ToolFailure::with_info(err.message.clone(), info)
            }
        }
    }
}

impl From<FsError> for EditorError {
    fn from(err: FsError) -> Self {
        Self::Fs(err)
    }
}

impl fmt::Display for EditorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(d) | Self::Args(d) => fmt::Display::fmt(d, f),
            Self::Fs(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl std::error::Error for EditorError {}

/// Clip `content` to at most `max_output_chars` Unicode scalar values on a UTF-8
/// character boundary, appending [`TRUNCATED_MESSAGE`] when clipped
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:34-38`,
/// `upstream/dsh/packages/util/output-retention/src/index.ts:425-429`).
pub fn maybe_truncate(content: &str, max_output_chars: usize) -> String {
    match content.char_indices().nth(max_output_chars) {
        None => content.to_owned(),
        Some((byte_idx, _)) => {
            let mut out = String::with_capacity(byte_idx + TRUNCATED_MESSAGE.len());
            out.push_str(&content[..byte_idx]);
            out.push_str(TRUNCATED_MESSAGE);
            out
        }
    }
}

/// Find all non-overlapping UTF-8 byte offsets where `search` occurs verbatim in `content`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:44-54`).
///
/// Returns an empty `Vec` if `search` is empty (preventing non-termination).
pub fn match_offsets(content: &str, search: &str) -> Vec<usize> {
    if search.is_empty() {
        return Vec::new();
    }
    content.match_indices(search).map(|(idx, _)| idx).collect()
}

/// Map UTF-8 byte offsets in `content` to 1-based line numbers
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:56-67`).
///
/// Runs in a single linear scan when `offsets` are non-decreasing (as returned by
/// [`match_offsets`]); handles unsorted or out-of-bounds offsets safely without panicking.
pub fn line_numbers_at(content: &str, offsets: &[usize]) -> Vec<usize> {
    let bytes = content.as_bytes();
    let mut line = 1usize;
    let mut cursor = 0usize;
    let mut result = Vec::with_capacity(offsets.len());
    for &raw_offset in offsets {
        let offset = raw_offset.min(bytes.len());
        if offset < cursor {
            line = 1;
            cursor = 0;
        }
        while cursor < offset {
            if bytes[cursor] == b'\n' {
                line += 1;
            }
            cursor += 1;
        }
        result.push(line);
    }
    result
}

/// Require a string parameter for `command`, optionally forbidding the empty string
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:126-137`).
pub fn required_for_command<'a>(
    value: Option<&'a str>,
    parameter: &str,
    command: &str,
    allow_empty: bool,
) -> Result<&'a str, EditorError> {
    let Some(v) = value else {
        return Err(EditorError::args(
            format!("Parameter `{parameter}` is required for command: {command}"),
            format!("string parameter `{parameter}` for command `{command}`"),
            format!("parameter `{parameter}` omitted or null"),
            "harness-fs::editor::core::required_for_command (dsh tool-str-replace-editor/src/index.ts:132)",
            format!("provide parameter `{parameter}` when invoking command `{command}`"),
        ));
    };
    if !allow_empty && v.is_empty() {
        return Err(EditorError::args(
            format!("Parameter `{parameter}` is empty for command: {command}"),
            format!("non-empty string parameter `{parameter}` for command `{command}`"),
            format!("empty string for `{parameter}`"),
            "harness-fs::editor::core::required_for_command (dsh tool-str-replace-editor/src/index.ts:133-135)",
            format!("provide a non-empty `{parameter}` for command `{command}`"),
        ));
    }
    Ok(v)
}

/// Format file content with 6-column right-aligned `cat -n` line numbers, optional
/// 1-based inclusive `view_range` slicing (`[start, -1]` to EOF), and clipping via
/// [`maybe_truncate`] (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:139-186`).
pub fn format_file_view(
    path: &str,
    content: &str,
    max_output_chars: usize,
    view_range: Option<&[i64]>,
) -> Result<String, EditorError> {
    let all_lines: Vec<&str> = content.split('\n').collect();
    let total_lines = all_lines.len() as i64;
    let mut lines: &[&str] = &all_lines;
    let mut initial_line: i64 = 1;
    let mut prompt = format!(
        "Here's the content of {path} with line numbers (which has a total of {} lines)",
        all_lines.len()
    );

    if let Some(range) = view_range {
        if range.len() != 2 {
            return Err(EditorError::args(
                "Invalid `view_range`. It should be a list of two integers.",
                "list of exactly two integers [start_line, end_line]",
                format!("list of {} element(s)", range.len()),
                "harness-fs::editor::core::format_file_view (dsh tool-str-replace-editor/src/index.ts:151-158)",
                "pass `view_range` as `[start_line, end_line]` or `[start_line, -1]`",
            ));
        }
        initial_line = range[0];
        let final_line = range[1];
        let range_str = format!("[{initial_line}, {final_line}]");

        if initial_line < 1 || initial_line > total_lines {
            return Err(EditorError::args(
                format!(
                    "Invalid `view_range`: {range_str}. Its first element `{initial_line}` should be within the range of lines of the file: [1, {total_lines}]"
                ),
                format!("1 <= start_line <= {total_lines}"),
                format!("start_line = {initial_line}"),
                "harness-fs::editor::core::format_file_view (dsh tool-str-replace-editor/src/index.ts:161-165)",
                format!("set start_line between 1 and {total_lines}"),
            ));
        }
        if final_line > total_lines {
            return Err(EditorError::args(
                format!(
                    "Invalid `view_range`: {range_str}. Its second element `{final_line}` should be smaller than the number of lines in the file: `{total_lines}`"
                ),
                format!("end_line <= {total_lines} or -1"),
                format!("end_line = {final_line}"),
                "harness-fs::editor::core::format_file_view (dsh tool-str-replace-editor/src/index.ts:166-170)",
                format!("set end_line <= {total_lines} or use -1 to view to EOF"),
            ));
        }
        if final_line != -1 && final_line < initial_line {
            return Err(EditorError::args(
                format!(
                    "Invalid `view_range`: {range_str}. Its second element `{final_line}` should be larger or equal than its first `{initial_line}`"
                ),
                format!("end_line >= {initial_line} or -1"),
                format!("end_line = {final_line}"),
                "harness-fs::editor::core::format_file_view (dsh tool-str-replace-editor/src/index.ts:171-175)",
                format!("set end_line >= {initial_line} or use -1 to view to EOF"),
            ));
        }

        let start_idx = (initial_line - 1) as usize;
        lines = if final_line == -1 {
            &all_lines[start_idx..]
        } else {
            &all_lines[start_idx..(final_line as usize)]
        };
        prompt.push_str(&format!(" with view_range=[{initial_line}, {final_line}]"));
    }

    let numbered = lines
        .iter()
        .enumerate()
        .map(|(index, line)| format!("{:>6}  {line}", initial_line + index as i64))
        .collect::<Vec<_>>()
        .join("\n");

    Ok(maybe_truncate(
        &format!("{prompt}:\n{numbered}\n"),
        max_output_chars,
    ))
}

/// Returns `true` if a directory entry basename is visible under `view` directory listing
/// rules: excludes dotfiles (`.`), `node_modules`, and `__pycache__`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:197-200`).
pub fn is_visible_dir_entry(name: &str) -> bool {
    !name.starts_with('.') && name != "node_modules" && name != "__pycache__"
}

/// Map [`FsEntryType`] to its single-character directory listing column marker
/// (`d` / `f` / `?`; `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:201`).
pub const fn dir_entry_type_marker(entry_type: FsEntryType) -> char {
    match entry_type {
        FsEntryType::Directory => 'd',
        FsEntryType::File => 'f',
        FsEntryType::Other => '?',
    }
}

/// One row passed into [`format_directory_listing`]
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:201-202`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryListingRow {
    pub entry_type: FsEntryType,
    pub display_path: String,
}

/// Pure renderer for `view` on a directory: prepends the root `d\t<root>` row, sorts all
/// rows stably by path in Unicode codepoint order, clips the listing body via
/// [`maybe_truncate`], and wraps it with the canonical 2-level header
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:209-216`).
pub fn format_directory_listing(
    root_display_path: &str,
    entries: &[DirectoryListingRow],
    max_output_chars: usize,
) -> String {
    let mut rows: Vec<String> = Vec::with_capacity(entries.len() + 1);
    rows.push(format!("d\t{root_display_path}"));
    for entry in entries {
        rows.push(format!(
            "{}\t{}",
            dir_entry_type_marker(entry.entry_type),
            entry.display_path
        ));
    }
    rows.sort_by(|left, right| {
        let left_path = left.split_once('\t').map_or(left.as_str(), |(_, p)| p);
        let right_path = right.split_once('\t').map_or(right.as_str(), |(_, p)| p);
        left_path.cmp(right_path)
    });
    let body = format!("{}\n", rows.join("\n"));
    let listing = maybe_truncate(&body, max_output_chars);
    format!(
        "Here're the files and directories up to 2 levels deep in {root_display_path}, excluding hidden items, node_modules, and Python cache directories:\n{listing}\n"
    )
}
