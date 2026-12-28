//! `str_replace_editor` command execution (`view`, `create`, `str_replace`, `insert`),
//! strict JSON argument decoding, and model-facing [`ToolDefinition`] (M2-010).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:91-124`
//!     (`resolveTarget`, `statExisting`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:188-240`
//!     (`listDirectory`, `viewPath`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:242-280`
//!     (`createFile`: pre-check `FS_ALREADY_EXISTS`, guarded `createIfAbsent` race
//!     remapping `FS_NOT_OBSERVED` -> `FS_ALREADY_EXISTS` with cause)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:282-334`
//!     (`replaceInFile`: `new_str === null` rejection, unique verbatim replacement,
//!     `FS_EDIT_NOT_FOUND`, `FS_AMBIGUOUS_EDIT` with 1-based line list, `replaceIfVersion`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:336-381`
//!     (`insertInFile`: `insert_line` integer + `[0, lines]` check, insert-after semantics,
//!     `replaceIfVersion`)
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:433-509`
//!     (`registerStrReplaceEditor`: tool name `str_replace_editor`, schema, dispatch)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all filesystem I/O routed strictly through
//!     injected `FileSystem` seam; zero ambient side effects in `harness-core`, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]`, Invariant #2)
//!   - `docs/blood-design.md` §1–§3, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`)**:
//!   - Synchronous pure-`std` execution over [`FsToolContext`] (`FileSystem` + optional
//!     `ObservedStateGate`), replacing Cordis `fs/write-intent` / `fs/edit-intent`
//!     waterfalls with direct `ObservedStateGate` calls (falling back to upstream default
//!     `CreateIfAbsent` / `ReplaceIfVersion { version: info.version }` when no policy is
//!     attached).
//!   - `MutationPolicy` / `sandboxPolicy` (`fs-sandbox` P0 security) is deferred to the
//!     dedicated sandbox batch (registered in `docs/tasks/M2-batch5.yaml`); optional
//!     `LocalFileSystemConfig::confined_root` still applies automatically through `ctx.fs`.

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{ToolDefinition, ToolExecutionRequest, ToolExecutionSuccess, ToolInput};

use crate::editor::core::{
    format_directory_listing, format_file_view, is_visible_dir_entry, line_numbers_at,
    match_offsets, required_for_command, DirectoryListingRow, EditorCommand, EditorConfig,
    EditorError, NullableArg, MAX_SAFE_INTEGER,
};
use crate::editor::present::EditorArgs;
use crate::search::json::{parse_json, JsonVal};
use crate::tools::FsToolContext;
use crate::types::{
    FsEntryType, FsError, FsErrorCode, FsInfo, FsObservation, FsResolveOptions, FsTarget,
    FsWriteIntent,
};

/// Resolve an absolute target path through `ctx.fs`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:91-102`).
pub fn resolve_editor_target(
    ctx: &FsToolContext,
    path: &str,
    abort: Option<Arc<AtomicBool>>,
) -> Result<FsTarget, EditorError> {
    if path.trim().is_empty() {
        return Err(EditorError::args(
            "path must be a non-empty string",
            "non-empty absolute path",
            "empty or whitespace-only path",
            "harness-fs::editor::tool::resolve_editor_target (dsh tool-str-replace-editor/src/index.ts:96)",
            "provide a non-empty absolute path starting with `/`",
        ));
    }
    if !Path::new(path).is_absolute() {
        return Err(EditorError::args(
            format!(
                "The path {path} is not an absolute path, it should start with `/`. Maybe you meant /{path}?"
            ),
            "absolute path starting with `/`",
            format!("relative path `{path}`"),
            "harness-fs::editor::tool::resolve_editor_target (dsh tool-str-replace-editor/src/index.ts:97-99)",
            format!("pass an absolute path such as `/{path}`"),
        ));
    }
    let opts = FsResolveOptions { cwd: None, abort };
    ctx.fs.resolve(path, &opts).map_err(EditorError::Fs)
}

/// Stat an existing target, recording an `Absent` observation on missing paths and
/// rejecting directories for non-`view` commands
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:104-124`).
fn stat_existing(
    ctx: &FsToolContext,
    target: &FsTarget,
    command: EditorCommand,
    abort: Option<&AtomicBool>,
) -> Result<FsInfo, EditorError> {
    let info = ctx.fs.stat(target, abort)?;
    let Some(info) = info else {
        ctx.emit_observed(target, FsObservation::Absent);
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::NotFound,
            format!(
                "The path {} does not exist. Please provide a valid path.",
                target.display_path
            ),
            "existing file or directory",
            format!("path `{}` does not exist", target.display_path),
            "harness-fs::editor::tool::stat_existing (dsh tool-str-replace-editor/src/index.ts:112-117)",
            "verify the absolute path or create the file with command `create`",
        )));
    };
    if info.entry_type == FsEntryType::Directory && command != EditorCommand::View {
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::NotRegularFile,
            format!(
                "The path {} is a directory and only the `view` command can be used on directories",
                target.display_path
            ),
            "regular file target",
            format!("directory `{}`", target.display_path),
            "harness-fs::editor::tool::stat_existing (dsh tool-str-replace-editor/src/index.ts:118-122)",
            "use command `view` on directories or pass a regular file path",
        )));
    }
    Ok(info)
}

/// Traverse up to 2 levels deep through `ctx.fs.list_dir` and render the sorted listing
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:188-217`).
fn list_directory(
    ctx: &FsToolContext,
    target: &FsTarget,
    max_output_chars: usize,
    abort: Option<&AtomicBool>,
) -> Result<String, EditorError> {
    fn visit(
        ctx: &FsToolContext,
        dir: &FsTarget,
        depth: usize,
        abort: Option<&AtomicBool>,
        rows: &mut Vec<DirectoryListingRow>,
    ) -> Result<(), EditorError> {
        let entries = ctx.fs.list_dir(dir, abort)?;
        for entry in entries.into_iter().filter(|e| is_visible_dir_entry(&e.name)) {
            let is_dir = entry.entry_type == FsEntryType::Directory;
            rows.push(DirectoryListingRow {
                entry_type: entry.entry_type,
                display_path: entry.target.display_path.clone(),
            });
            if is_dir && depth < 2 {
                visit(ctx, &entry.target, depth + 1, abort, rows)?;
            }
        }
        Ok(())
    }

    let mut rows = Vec::new();
    visit(ctx, target, 1, abort, &mut rows)?;
    Ok(format_directory_listing(
        &target.display_path,
        &rows,
        max_output_chars,
    ))
}

/// Execute `str_replace_editor` command `view`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:219-240`).
pub fn view_path(
    ctx: &FsToolContext,
    path: &str,
    view_range: Option<&[i64]>,
    max_output_chars: usize,
    abort: Option<Arc<AtomicBool>>,
) -> Result<String, EditorError> {
    let abort_ref = abort.as_deref();
    let target = resolve_editor_target(ctx, path, abort.clone())?;
    let info = stat_existing(ctx, &target, EditorCommand::View, abort_ref)?;
    if info.entry_type == FsEntryType::Directory {
        if view_range.is_some() {
            return Err(EditorError::args(
                "The `view_range` parameter is not allowed when `path` points to a directory.",
                "omitted or null `view_range` for directory path",
                "non-null `view_range` supplied with directory target",
                "harness-fs::editor::tool::view_path (dsh tool-str-replace-editor/src/index.ts:229-231)",
                "omit `view_range` when viewing a directory",
            ));
        }
        return list_directory(ctx, &target, max_output_chars, abort_ref);
    }
    if info.entry_type != FsEntryType::File {
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::NotRegularFile,
            format!(
                "cannot view \"{}\": not a regular file or directory",
                target.display_path
            ),
            "regular file or directory",
            info.entry_type.as_str(),
            "harness-fs::editor::tool::view_path (dsh tool-str-replace-editor/src/index.ts:234-236)",
            "pass a regular file or directory path to `view`",
        )));
    }
    let content = ctx.fs.read_text(&target, abort_ref)?;
    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: info.version,
        },
    );
    format_file_view(&target.display_path, &content, max_output_chars, view_range)
}

/// Execute `str_replace_editor` command `create`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:242-280`).
pub fn create_file(
    ctx: &FsToolContext,
    path: &str,
    file_text: Option<&str>,
    abort: Option<Arc<AtomicBool>>,
) -> Result<String, EditorError> {
    let content = required_for_command(file_text, "file_text", "create", true)?;
    let abort_ref = abort.as_deref();
    let target = resolve_editor_target(ctx, path, abort.clone())?;

    let already_exists = |cause: Option<&FsError>| -> EditorError {
        let mut err = FsError::new(
            FsErrorCode::AlreadyExists,
            format!(
                "File already exists at: {}. Cannot overwrite files using command `create`.",
                target.display_path
            ),
            "absent target path for `create`",
            format!("file already exists at `{}`", target.display_path),
            "harness-fs::editor::tool::create_file (dsh tool-str-replace-editor/src/index.ts:252-256)",
            "use `str_replace` or `insert` to modify an existing file",
        );
        if let Some(c) = cause {
            err = err.with_cause(c.to_string());
        }
        EditorError::Fs(err)
    };

    if ctx.fs.stat(&target, abort_ref)?.is_some() {
        return Err(already_exists(None));
    }

    let owner = ctx.current_owner();
    let intent = match ctx.policy.as_ref() {
        Some(policy) => policy.write_intent(owner.as_ref(), &target),
        None => FsWriteIntent::CreateIfAbsent,
    };

    let outcome = match ctx.fs.write_text(&target, content, Some(&intent), abort_ref) {
        Ok(outcome) => outcome,
        Err(err) if err.code == FsErrorCode::NotObserved => {
            // A file created after the absence check makes guarded creation report it as unread.
            return Err(already_exists(Some(&err)));
        }
        Err(err) => return Err(EditorError::Fs(err)),
    };

    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: outcome.version,
        },
    );
    Ok(format!(
        "New file created successfully at: {}",
        target.display_path
    ))
}

/// Execute `str_replace_editor` command `str_replace`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:282-334`).
pub fn replace_in_file(
    ctx: &FsToolContext,
    path: &str,
    old_str: Option<&str>,
    new_str: &NullableArg<String>,
    abort: Option<Arc<AtomicBool>>,
) -> Result<String, EditorError> {
    if new_str.is_null() {
        return Err(EditorError::args(
            "Parameter `new_str` must be omitted or contain a string for command: str_replace",
            "omitted or string `new_str` parameter",
            "`new_str` was explicitly set to null",
            "harness-fs::editor::tool::replace_in_file (dsh tool-str-replace-editor/src/index.ts:290-292)",
            "omit `new_str` to delete the matched text or pass a replacement string",
        ));
    }
    let abort_ref = abort.as_deref();
    let target = resolve_editor_target(ctx, path, abort.clone())?;
    let owner = ctx.current_owner();
    let policy_version = match ctx.policy.as_ref() {
        Some(policy) => Some(policy.edit_intent(owner.as_ref(), &target)?),
        None => None,
    };
    let old_value = required_for_command(old_str, "old_str", "str_replace", false)?;
    let new_value = new_str.as_deref_str().unwrap_or("");
    let info = stat_existing(ctx, &target, EditorCommand::StrReplace, abort_ref)?;
    if info.entry_type != FsEntryType::File {
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::NotRegularFile,
            format!("cannot edit \"{}\": not a regular file", target.display_path),
            "regular file",
            info.entry_type.as_str(),
            "harness-fs::editor::tool::replace_in_file (dsh tool-str-replace-editor/src/index.ts:299-301)",
            "pass a regular file path to `str_replace`",
        )));
    }

    let before = ctx.fs.read_text(&target, abort_ref)?;
    let offsets = match_offsets(&before, old_value);
    let Some(&offset) = offsets.first() else {
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::EditNotFound,
            format!(
                "No replacement was performed, old_str `{old_value}` did not appear verbatim in {}.",
                target.display_path
            ),
            "verbatim occurrence of `old_str` in file",
            "0 occurrences found",
            "harness-fs::editor::tool::replace_in_file (dsh tool-str-replace-editor/src/index.ts:305-310)",
            "view the file to confirm exact whitespace and content of `old_str`",
        )));
    };
    if offsets.len() > 1 {
        let lines = line_numbers_at(&before, &offsets);
        let line_list = lines
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::AmbiguousEdit,
            format!(
                "No replacement was performed. Multiple occurrences of old_str `{old_value}` in lines [{line_list}]. Please ensure it is unique"
            ),
            "exactly 1 verbatim occurrence of `old_str`",
            format!("{} occurrences in lines [{line_list}]", offsets.len()),
            "harness-fs::editor::tool::replace_in_file (dsh tool-str-replace-editor/src/index.ts:311-317)",
            "include more surrounding context lines in `old_str` so it matches uniquely",
        )));
    }

    let mut after = String::with_capacity(before.len() - old_value.len() + new_value.len());
    after.push_str(&before[..offset]);
    after.push_str(new_value);
    after.push_str(&before[offset + old_value.len()..]);

    let expected = FsWriteIntent::ReplaceIfVersion {
        version: policy_version.unwrap_or(info.version),
    };
    let outcome = ctx
        .fs
        .write_text(&target, &after, Some(&expected), abort_ref)?;
    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: outcome.version,
        },
    );
    Ok(format!(
        "The file {} has been edited successfully.",
        target.display_path
    ))
}

/// Execute `str_replace_editor` command `insert`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:336-381`).
pub fn insert_in_file(
    ctx: &FsToolContext,
    path: &str,
    insert_line: Option<i64>,
    new_str: Option<&str>,
    abort: Option<Arc<AtomicBool>>,
) -> Result<String, EditorError> {
    let Some(line_num) = insert_line else {
        return Err(EditorError::args(
            "Parameter `insert_line` is required for command: insert",
            "integer parameter `insert_line` for command `insert`",
            "`insert_line` omitted or null",
            "harness-fs::editor::tool::insert_in_file (dsh tool-str-replace-editor/src/index.ts:344)",
            "provide integer `insert_line` in `[0, line_count]`",
        ));
    };
    let value = required_for_command(new_str, "new_str", "insert", true)?;
    let abort_ref = abort.as_deref();
    let target = resolve_editor_target(ctx, path, abort.clone())?;
    let owner = ctx.current_owner();
    let policy_version = match ctx.policy.as_ref() {
        Some(policy) => Some(policy.edit_intent(owner.as_ref(), &target)?),
        None => None,
    };
    let info = stat_existing(ctx, &target, EditorCommand::Insert, abort_ref)?;
    if info.entry_type != FsEntryType::File {
        return Err(EditorError::Fs(FsError::new(
            FsErrorCode::NotRegularFile,
            format!(
                "cannot insert into \"{}\": not a regular file",
                target.display_path
            ),
            "regular file",
            info.entry_type.as_str(),
            "harness-fs::editor::tool::insert_in_file (dsh tool-str-replace-editor/src/index.ts:350-352)",
            "pass a regular file path to `insert`",
        )));
    }

    let before = ctx.fs.read_text(&target, abort_ref)?;
    let lines: Vec<&str> = before.split('\n').collect();
    let total_lines = lines.len() as i64;
    if line_num < 0 || line_num > total_lines {
        return Err(EditorError::args(
            format!(
                "Invalid `insert_line` parameter: {line_num}. It should be within the range of lines of the file: [0, {total_lines}]"
            ),
            format!("0 <= insert_line <= {total_lines}"),
            format!("insert_line = {line_num}"),
            "harness-fs::editor::tool::insert_in_file (dsh tool-str-replace-editor/src/index.ts:355-359)",
            format!("set `insert_line` between 0 and {total_lines}"),
        ));
    }

    let split_idx = line_num as usize;
    let insert_lines: Vec<&str> = value.split('\n').collect();
    let mut merged: Vec<&str> = Vec::with_capacity(lines.len() + insert_lines.len());
    merged.extend_from_slice(&lines[..split_idx]);
    merged.extend_from_slice(&insert_lines);
    merged.extend_from_slice(&lines[split_idx..]);
    let after = merged.join("\n");

    let expected = FsWriteIntent::ReplaceIfVersion {
        version: policy_version.unwrap_or(info.version),
    };
    let outcome = ctx
        .fs
        .write_text(&target, &after, Some(&expected), abort_ref)?;
    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: outcome.version,
        },
    );
    Ok(format!(
        "The file {} has been edited successfully.",
        target.display_path
    ))
}

/// Dispatch one typed [`EditorArgs`] call across the four `str_replace_editor` commands
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:489-507`).
pub fn execute_editor(
    ctx: &FsToolContext,
    config: &EditorConfig,
    args: &EditorArgs,
    abort: Option<Arc<AtomicBool>>,
) -> Result<String, EditorError> {
    config.validate()?;
    match args.command {
        EditorCommand::View => view_path(
            ctx,
            &args.path,
            args.view_range.as_option().map(Vec::as_slice),
            config.max_output_chars,
            abort,
        ),
        EditorCommand::Create => {
            create_file(ctx, &args.path, args.file_text.as_deref_str(), abort)
        }
        EditorCommand::StrReplace => replace_in_file(
            ctx,
            &args.path,
            args.old_str.as_deref_str(),
            &args.new_str,
            abort,
        ),
        EditorCommand::Insert => insert_in_file(
            ctx,
            &args.path,
            args.insert_line.as_option().copied(),
            args.new_str.as_deref_str(),
            abort,
        ),
    }
}

/// Construct the standalone model-facing `str_replace_editor` [`ToolDefinition`]
/// (`declared_caps = [Cap::Fs]`, `name = "str_replace_editor"`)
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:433-538`).
///
/// Validates `config` eagerly (matching DSH `apply`) before returning the tool definition.
pub fn str_replace_editor_tool(
    ctx: FsToolContext,
    config: EditorConfig,
) -> Result<ToolDefinition, EditorError> {
    config.validate()?;
    let description = config.description.clone();
    Ok(ToolDefinition::new("str_replace_editor", description, move |req| {
        let args = extract_editor_args(req).map_err(|e| e.to_tool_failure())?;
        let rendered = execute_editor(&ctx, &config, &args, None)
            .map_err(|e| e.to_tool_failure())?;
        Ok(ToolExecutionSuccess::text(rendered))
    })
    .with_declared_caps([Cap::Fs]))
}

/// Strictly decode and type-check [`EditorArgs`] from [`ToolInput::Text`] (JSON object) or
/// [`ToolInput::Map`], following `harness-fs::search`'s strict RFC 8259 JSON precedent
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:438-484`).
pub fn extract_editor_args(req: &ToolExecutionRequest) -> Result<EditorArgs, EditorError> {
    match &req.arguments {
        ToolInput::Text(raw) => parse_editor_args_json(raw),
        ToolInput::Map(map) => parse_editor_args_map(map),
    }
}

fn json_val_to_integer(val: &JsonVal) -> Option<i64> {
    match val {
        JsonVal::Int(n) => Some(*n),
        JsonVal::Float(f)
            if f.is_finite()
                && f.fract() == 0.0
                && f.abs() <= MAX_SAFE_INTEGER as f64 =>
        {
            Some(*f as i64)
        }
        _ => None,
    }
}

fn extract_optional_nullable_string(
    obj: &std::collections::BTreeMap<String, JsonVal>,
    key: &str,
) -> Result<NullableArg<String>, EditorError> {
    match obj.get(key) {
        None => Ok(NullableArg::Omitted),
        Some(JsonVal::Null) => Ok(NullableArg::Null),
        Some(JsonVal::Str(s)) => Ok(NullableArg::Value(s.clone())),
        Some(other) => Err(EditorError::args(
            format!("Parameter `{key}` must be a string or null"),
            format!("string or null for `{key}`"),
            format!("unexpected JSON value for `{key}`: {}", json_kind(other)),
            "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:450-476)",
            format!("pass a string, null, or omit `{key}`"),
        )),
    }
}

fn json_kind(val: &JsonVal) -> &'static str {
    match val {
        JsonVal::Null => "null",
        JsonVal::Bool(_) => "boolean",
        JsonVal::Int(_) => "integer",
        JsonVal::Float(_) => "number",
        JsonVal::Str(_) => "string",
        JsonVal::Array(_) => "array",
        JsonVal::Object(_) => "object",
    }
}

/// Strictly parse and type-check JSON arguments for `str_replace_editor`.
pub fn parse_editor_args_json(raw: &str) -> Result<EditorArgs, EditorError> {
    let parsed = parse_json(raw).map_err(|msg| {
        EditorError::args(
            format!("invalid JSON tool arguments: {msg}"),
            "valid JSON object matching str_replace_editor schema",
            msg,
            "harness-fs::editor::tool::parse_editor_args_json",
            "provide a valid JSON object with `command` and `path`",
        )
    })?;
    let Some(obj) = parsed.as_object() else {
        return Err(EditorError::args(
            "invalid JSON tool arguments: expected object",
            "JSON object",
            json_kind(&parsed),
            "harness-fs::editor::tool::parse_editor_args_json",
            "pass a JSON object `{...}` as tool arguments",
        ));
    };

    let command_str = match obj.get("command") {
        Some(JsonVal::Str(s)) => s.as_str(),
        Some(other) => {
            return Err(EditorError::args(
                "Parameter `command` must be one of: `view`, `create`, `str_replace`, `insert`",
                "string enum (`view` | `create` | `str_replace` | `insert`)",
                json_kind(other),
                "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:439-444)",
                "set `command` to one of `view`, `create`, `str_replace`, or `insert`",
            ));
        }
        None => {
            return Err(EditorError::args(
                "missing required argument `command`",
                "string enum (`view` | `create` | `str_replace` | `insert`)",
                "missing `command`",
                "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:439-444)",
                "provide `command` (`view`, `create`, `str_replace`, or `insert`)",
            ));
        }
    };
    let Some(command) = EditorCommand::from_cmd_str(command_str) else {
        return Err(EditorError::args(
            format!(
                "Invalid `command`: `{command_str}`. Allowed options are: `view`, `create`, `str_replace`, `insert`."
            ),
            "one of `view`, `create`, `str_replace`, `insert`",
            format!("`{command_str}`"),
            "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:442)",
            "use one of `view`, `create`, `str_replace`, or `insert`",
        ));
    };

    let path = match obj.get("path") {
        Some(JsonVal::Str(s)) => s.clone(),
        Some(other) => {
            return Err(EditorError::args(
                "Parameter `path` must be a string",
                "string `path`",
                json_kind(other),
                "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:445-449)",
                "provide an absolute path string in `path`",
            ));
        }
        None => {
            return Err(EditorError::args(
                "missing required argument `path`",
                "absolute string `path`",
                "missing `path`",
                "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:445-449)",
                "provide an absolute path string in `path`",
            ));
        }
    };

    let file_text = extract_optional_nullable_string(obj, "file_text")?;
    let new_str = extract_optional_nullable_string(obj, "new_str")?;
    let old_str = extract_optional_nullable_string(obj, "old_str")?;

    let insert_line = match obj.get("insert_line") {
        None => NullableArg::Omitted,
        Some(JsonVal::Null) => NullableArg::Null,
        Some(val) => match json_val_to_integer(val) {
            Some(n) => NullableArg::Value(n),
            None => {
                return Err(EditorError::args(
                    "Parameter `insert_line` must be an integer or null",
                    "integer or null for `insert_line`",
                    json_kind(val),
                    "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:454-457)",
                    "pass an integer line number, null, or omit `insert_line`",
                ));
            }
        },
    };

    let view_range = match obj.get("view_range") {
        None => NullableArg::Omitted,
        Some(JsonVal::Null) => NullableArg::Null,
        Some(JsonVal::Array(items)) => {
            let mut ints = Vec::with_capacity(items.len());
            for item in items {
                match json_val_to_integer(item) {
                    Some(n) => ints.push(n),
                    None => {
                        return Err(EditorError::args(
                            "Invalid `view_range`. It should be a list of two integers.",
                            "array of integers for `view_range`",
                            format!("array containing {}", json_kind(item)),
                            "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:473-482)",
                            "pass `view_range` as `[start_line, end_line]` of two integers",
                        ));
                    }
                }
            }
            NullableArg::Value(ints)
        }
        Some(other) => {
            return Err(EditorError::args(
                "Invalid `view_range`. It should be a list of two integers.",
                "array of two integers or null for `view_range`",
                json_kind(other),
                "harness-fs::editor::tool::parse_editor_args_json (dsh tool-str-replace-editor/src/index.ts:473-482)",
                "pass `view_range` as `[start_line, end_line]`, null, or omit it",
            ));
        }
    };

    Ok(EditorArgs {
        command,
        path,
        file_text,
        insert_line,
        new_str,
        old_str,
        view_range,
    })
}

fn parse_editor_args_map(
    map: &std::collections::BTreeMap<String, String>,
) -> Result<EditorArgs, EditorError> {
    let command_str = map.get("command").map(String::as_str).ok_or_else(|| {
        EditorError::args(
            "missing required argument `command`",
            "string enum (`view` | `create` | `str_replace` | `insert`)",
            "missing `command`",
            "harness-fs::editor::tool::parse_editor_args_map",
            "provide `command` (`view`, `create`, `str_replace`, or `insert`)",
        )
    })?;
    let Some(command) = EditorCommand::from_cmd_str(command_str) else {
        return Err(EditorError::args(
            format!(
                "Invalid `command`: `{command_str}`. Allowed options are: `view`, `create`, `str_replace`, `insert`."
            ),
            "one of `view`, `create`, `str_replace`, `insert`",
            format!("`{command_str}`"),
            "harness-fs::editor::tool::parse_editor_args_map",
            "use one of `view`, `create`, `str_replace`, or `insert`",
        ));
    };

    let path = map.get("path").cloned().ok_or_else(|| {
        EditorError::args(
            "missing required argument `path`",
            "absolute string `path`",
            "missing `path`",
            "harness-fs::editor::tool::parse_editor_args_map",
            "provide an absolute path string in `path`",
        )
    })?;

    let opt_str = |key: &str| match map.get(key) {
        None => NullableArg::Omitted,
        Some(v) => NullableArg::Value(v.clone()),
    };

    let insert_line = match map.get("insert_line") {
        None => NullableArg::Omitted,
        Some(raw) => match raw.trim().parse::<i64>() {
            Ok(n) => NullableArg::Value(n),
            Err(_) => {
                return Err(EditorError::args(
                    "Parameter `insert_line` must be an integer or null",
                    "integer string for `insert_line`",
                    format!("`{raw}`"),
                    "harness-fs::editor::tool::parse_editor_args_map",
                    "provide an integer value for `insert_line`",
                ));
            }
        },
    };

    let view_range = match map.get("view_range") {
        None => NullableArg::Omitted,
        Some(raw) => {
            let parsed = parse_json(raw).map_err(|msg| {
                EditorError::args(
                    "Invalid `view_range`. It should be a list of two integers.",
                    "JSON array of two integers for `view_range`",
                    msg,
                    "harness-fs::editor::tool::parse_editor_args_map",
                    "pass `view_range` as `[start_line, end_line]`",
                )
            })?;
            match parsed {
                JsonVal::Null => NullableArg::Null,
                JsonVal::Array(items) => {
                    let mut ints = Vec::with_capacity(items.len());
                    for item in items {
                        match json_val_to_integer(&item) {
                            Some(n) => ints.push(n),
                            None => {
                                return Err(EditorError::args(
                                    "Invalid `view_range`. It should be a list of two integers.",
                                    "array of integers for `view_range`",
                                    format!("array containing {}", json_kind(&item)),
                                    "harness-fs::editor::tool::parse_editor_args_map",
                                    "pass `view_range` as `[start_line, end_line]`",
                                ));
                            }
                        }
                    }
                    NullableArg::Value(ints)
                }
                other => {
                    return Err(EditorError::args(
                        "Invalid `view_range`. It should be a list of two integers.",
                        "array of two integers or null for `view_range`",
                        json_kind(&other),
                        "harness-fs::editor::tool::parse_editor_args_map",
                        "pass `view_range` as `[start_line, end_line]`",
                    ));
                }
            }
        }
    };

    Ok(EditorArgs {
        command,
        path,
        file_text: opt_str("file_text"),
        insert_line,
        new_str: opt_str("new_str"),
        old_str: opt_str("old_str"),
        view_range,
    })
}
