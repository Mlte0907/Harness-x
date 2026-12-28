//! Model-facing `read`, `write`, and `edit` tools over [`FileSystem`] and
//! optional [`ObservedStateGate`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/read.ts:43-227` (`parseReadArgs`, `read` tool
//!     execution, stat-routed whole vs stream read, `fs/observed` present emission)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-target.ts:19-53` (`requireRegularReadTarget`,
//!     `resolveRegularReadTarget`: absence observation emission + non-regular rejection)
//!   - `upstream/dsh/packages/fs/tool-fs/src/write.ts:25-153` (`parseWriteArgs`,
//!     `formatWriteOutput`, `write` tool guarded via `writeIntent`, diff hunk baseline,
//!     `fs/observed` present emission, `remediateFsError`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/edit.ts:47-170` (`parseEditArgs`,
//!     `formatEditOutput`, `edit` tool guarded via `editIntent`, diff hunk baseline,
//!     `fs/observed` present emission, `remediateFsError`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/mutation-result.ts:16-23` (`mutationResult`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25` (`sessionResolveOptions`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on `read`,
//!     `write`, and `edit`, Invariant #2)
//!   - `docs/blood-design.md` §1 & §7 (structured `ToolFailure` carrying `ToolErrorInfo`
//!     with exact `FS_*` or `INVALID_INPUT` codes)
//! - **Own design (`own-design`)**:
//!   - [`FsToolContext`] injects `FileSystem`, optional [`ObservedStateGate`], optional
//!     [`FsObservationOwner`] provider, and optional session `cwd` provider directly (no
//!     Cordis event bus dependency; matches synchronous `harness-core::ToolDefinition`).
//!   - Pure-`std` JSON-object / `ToolInput::Map` argument parser and minimal JSON metadata
//!     formatter (zero external JSON dependencies).
//!   - `apply_patch`, `read_image`, `sandbox` escalation fields, and `exec-host` routing are
//!     deferred to subsequent batches (registered in `known_differences`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};

use crate::diff::{compute_hunk_diffs, remediate_fs_error, FileDiff};
use crate::policy::{FsObservationOwner, ObservedStateGate};
use crate::read_render::{
    build_window, format_read_output, FileReadOutcome, FileTextLine, ReadToolCaps, ReadWindow,
};
use crate::seam::FileSystem;
use crate::types::{
    FsEditRequest, FsEntryType, FsError, FsErrorCode, FsInfo, FsObservation, FsResolveOptions,
    FsTarget, FsWriteOperation,
};

/// Dynamic provider for the active session's current working directory
/// (`upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25`).
pub type SessionCwdFn = Arc<dyn Fn() -> Option<PathBuf> + Send + Sync>;

/// Dynamic provider for the active session's observation owner key.
pub type OwnerFn = Arc<dyn Fn() -> Option<FsObservationOwner> + Send + Sync>;

/// Shared dependency bundle injected into `read`, `write`, and `edit` tools.
#[derive(Clone)]
pub struct FsToolContext {
    /// Filesystem provider backing tool operations.
    pub fs: Arc<dyn FileSystem>,
    /// Optional observation policy enforcing read-before-modify and stale-version guards.
    /// When `None`, mutations fall back to bare unconditional provider semantics.
    pub policy: Option<Arc<ObservedStateGate>>,
    /// Optional observation owner resolver (e.g. active session id).
    pub owner: Option<OwnerFn>,
    /// Optional session working-directory resolver (`session-cwd.ts`).
    pub session_cwd: Option<SessionCwdFn>,
    /// Bounded read caps (line limit, max line length, max bytes, stream threshold).
    pub read_caps: ReadToolCaps,
}

impl FsToolContext {
    /// Construct a context backed by `fs` with default [`ReadToolCaps`] and no policy.
    pub fn new(fs: Arc<dyn FileSystem>) -> Self {
        Self {
            fs,
            policy: None,
            owner: None,
            session_cwd: None,
            read_caps: ReadToolCaps::default(),
        }
    }

    /// Attach an [`ObservedStateGate`] policy.
    pub fn with_policy(mut self, policy: Arc<ObservedStateGate>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Attach a fixed [`FsObservationOwner`] for all tool calls made through this context.
    pub fn with_owner(mut self, owner: FsObservationOwner) -> Self {
        self.owner = Some(Arc::new(move || Some(owner.clone())));
        self
    }

    /// Attach a dynamic observation owner provider closure.
    pub fn with_owner_provider(mut self, provider: OwnerFn) -> Self {
        self.owner = Some(provider);
        self
    }

    /// Attach a fixed session working directory for resolving relative paths
    /// (`upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts`).
    pub fn with_session_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        let cwd = cwd.into();
        self.session_cwd = Some(Arc::new(move || Some(cwd.clone())));
        self
    }

    /// Attach a dynamic session working-directory provider closure.
    pub fn with_session_cwd_provider(mut self, provider: SessionCwdFn) -> Self {
        self.session_cwd = Some(provider);
        self
    }

    /// Override [`ReadToolCaps`].
    pub fn with_read_caps(mut self, caps: ReadToolCaps) -> Self {
        self.read_caps = caps;
        self
    }

    pub(crate) fn current_owner(&self) -> Option<FsObservationOwner> {
        self.owner.as_ref().and_then(|f| f())
    }

    /// Build [`FsResolveOptions`] using the session's current directory when present
    /// (`upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25`).
    pub fn resolve_options(&self) -> FsResolveOptions {
        FsResolveOptions {
            cwd: self.session_cwd.as_ref().and_then(|f| f()),
            abort: None,
        }
    }

    pub(crate) fn emit_observed(&self, target: &FsTarget, observation: FsObservation) {
        if let Some(ref policy) = self.policy {
            let owner = self.current_owner();
            policy.observe(owner.as_ref(), target, observation);
        }
    }
}

/// Validated `read` arguments (`upstream/dsh/packages/fs/tool-fs/src/read.ts:36-40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadInput {
    pub file_path: String,
    pub offset: usize,
    pub limit: usize,
}

/// Validated `write` arguments (`upstream/dsh/packages/fs/tool-fs/src/write.ts:25-28`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteInput {
    pub file_path: String,
    pub content: String,
}

/// Validated `edit` arguments (`upstream/dsh/packages/fs/tool-fs/src/edit.ts:19-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditInput {
    pub file_path: String,
    pub old_string: String,
    pub new_string: String,
    pub replace_all: bool,
}

/// Structured outcome returned by [`execute_read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadToolOutcome {
    pub path: String,
    pub offset: usize,
    pub lines: Vec<FileTextLine>,
    pub total_lines: usize,
    pub truncated_by_bytes: bool,
    pub rendered: String,
}

/// Structured outcome returned by [`execute_write`] (includes contextual diff hunks from
/// `before`/`after` per `write.ts:104-112` & `mutation-result.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteToolOutcome {
    pub path: String,
    pub operation: FsWriteOperation,
    pub before: Option<String>,
    pub after: String,
    pub diffs: Vec<FileDiff>,
    pub rendered: String,
}

/// Structured outcome returned by [`execute_edit`] (includes contextual diff hunks from
/// `before`/`after` per `edit.ts:110-114` & `mutation-result.ts`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditToolOutcome {
    pub path: String,
    pub before: String,
    pub after: String,
    pub diffs: Vec<FileDiff>,
    pub rendered: String,
}

/// Validate `read` arguments (`upstream/dsh/packages/fs/tool-fs/src/read.ts:53-59`).
pub fn parse_read_args(
    file_path: &str,
    offset: Option<i64>,
    limit: Option<i64>,
    max_limit: usize,
) -> Result<ReadInput, ToolFailure> {
    if file_path.trim().is_empty() {
        return Err(args_error("file_path must be a non-empty string"));
    }
    let offset = match offset {
        None => 1usize,
        Some(v) if v >= 1 => usize::try_from(v)
            .map_err(|_| args_error("offset must be a positive integer"))?,
        Some(_) => return Err(args_error("offset must be a positive integer")),
    };
    let limit = match limit {
        None => max_limit,
        Some(v) if v >= 1 => usize::try_from(v)
            .map_err(|_| args_error("limit must be a positive integer"))?,
        Some(_) => return Err(args_error("limit must be a positive integer")),
    };
    if limit > max_limit {
        return Err(args_error(&format!(
            "limit must be less than or equal to {max_limit}"
        )));
    }
    Ok(ReadInput {
        file_path: file_path.to_owned(),
        offset,
        limit,
    })
}

/// Validate `write` arguments (`upstream/dsh/packages/fs/tool-fs/src/write.ts:25-28`).
pub fn parse_write_args(file_path: &str, content: &str) -> Result<WriteInput, ToolFailure> {
    if file_path.trim().is_empty() {
        return Err(args_error("file_path must be a non-empty string"));
    }
    Ok(WriteInput {
        file_path: file_path.to_owned(),
        content: content.to_owned(),
    })
}

/// Validate `edit` arguments (`upstream/dsh/packages/fs/tool-fs/src/edit.ts:47-57`).
pub fn parse_edit_args(
    file_path: &str,
    old_string: &str,
    new_string: &str,
    replace_all: Option<bool>,
) -> Result<EditInput, ToolFailure> {
    if file_path.trim().is_empty() {
        return Err(args_error("file_path must be a non-empty string"));
    }
    if old_string.is_empty() {
        return Err(args_error("old_string must be a non-empty string"));
    }
    if old_string == new_string {
        return Err(args_error("old_string and new_string must differ"));
    }
    Ok(EditInput {
        file_path: file_path.to_owned(),
        old_string: old_string.to_owned(),
        new_string: new_string.to_owned(),
        replace_all: replace_all.unwrap_or(false),
    })
}

/// Format a write outcome as the model-facing confirmation envelope
/// (`upstream/dsh/packages/fs/tool-fs/src/write.ts:36-43`).
pub fn format_write_output(display_path: &str, operation: FsWriteOperation) -> String {
    let verb = match operation {
        FsWriteOperation::Create => "Created",
        FsWriteOperation::Update => "Updated",
    };
    format!("<path>{display_path}</path>\n<type>file</type>\n<content>\n{verb} file\n</content>")
}

/// Format an edit outcome as the model-facing confirmation sentence
/// (`upstream/dsh/packages/fs/tool-fs/src/edit.ts:65-69`).
pub fn format_edit_output(display_path: &str, replace_all: bool) -> String {
    if replace_all {
        format!(
            "The file {display_path} has been updated. All occurrences were successfully replaced."
        )
    } else {
        format!("The file {display_path} has been updated successfully.")
    }
}

/// Observe absence and require a regular file target
/// (`upstream/dsh/packages/fs/tool-fs/src/read-target.ts:19-33`).
pub(crate) fn require_regular_read_target(
    ctx: &FsToolContext,
    target: &FsTarget,
    info: Option<FsInfo>,
) -> Result<FsInfo, FsError> {
    let Some(info) = info else {
        ctx.emit_observed(target, FsObservation::Absent);
        return Err(FsError::new(
            FsErrorCode::NotFound,
            format!("cannot read \"{}\": not found", target.display_path),
            "existing regular file",
            "target is absent",
            "harness-fs::tools::require_regular_read_target (dsh tool-fs/src/read-target.ts:24-27)",
            "check the path or create the file with write",
        ));
    };
    if info.entry_type != FsEntryType::File {
        return Err(FsError::new(
            FsErrorCode::NotRegularFile,
            format!(
                "cannot read \"{}\": not a regular file",
                target.display_path
            ),
            "regular file",
            info.entry_type.as_str(),
            "harness-fs::tools::require_regular_read_target (dsh tool-fs/src/read-target.ts:28-30)",
            "pass a regular file path instead of a directory or special file",
        ));
    }
    Ok(info)
}

/// Execute the `read` tool logic directly, returning structured [`ReadToolOutcome`]
/// (`upstream/dsh/packages/fs/tool-fs/src/read.ts:61-82,155-177`).
pub fn execute_read(ctx: &FsToolContext, input: &ReadInput) -> Result<ReadToolOutcome, FsError> {
    ctx.read_caps.validate()?;
    let resolve_opts = ctx.resolve_options();
    let target = ctx.fs.resolve(&input.file_path, &resolve_opts)?;
    let stat = ctx.fs.stat(&target, None)?;
    let info = require_regular_read_target(ctx, &target, stat)?;

    let window_req = ReadWindow {
        offset: input.offset,
        limit: input.limit,
        max_line_length: ctx.read_caps.max_line_length,
        max_bytes: ctx.read_caps.max_bytes,
    };

    let should_stream = info
        .size
        .map_or(true, |sz| sz >= ctx.read_caps.stream_min_size);
    let window = if should_stream {
        let stream = ctx.fs.stream_text(&target, None)?;
        build_window(stream, &window_req, &target.display_path)?
    } else {
        let text = ctx.fs.read_text(&target, None)?;
        build_window(std::iter::once(Ok(text)), &window_req, &target.display_path)?
    };

    let path = ctx.fs.process_path(&target);
    let rendered = format_read_output(
        &path,
        &FileReadOutcome {
            offset: input.offset,
            lines: window.lines.clone(),
            total_lines: window.total_lines,
            truncated_by_bytes: window.truncated_by_bytes,
        },
    );

    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: info.version,
        },
    );

    Ok(ReadToolOutcome {
        path,
        offset: input.offset,
        lines: window.lines,
        total_lines: window.total_lines,
        truncated_by_bytes: window.truncated_by_bytes,
        rendered,
    })
}

/// Execute the `write` tool logic directly, returning structured [`WriteToolOutcome`]
/// (`upstream/dsh/packages/fs/tool-fs/src/write.ts:115-137`, `mutation-result.ts:16-23`).
pub fn execute_write(
    ctx: &FsToolContext,
    input: &WriteInput,
) -> Result<WriteToolOutcome, FsError> {
    let resolve_opts = ctx.resolve_options();
    let target = ctx.fs.resolve(&input.file_path, &resolve_opts)?;
    let owner = ctx.current_owner();
    let intent = ctx
        .policy
        .as_ref()
        .map(|p| p.write_intent(owner.as_ref(), &target));

    let outcome = ctx
        .fs
        .write_text(&target, &input.content, intent.as_ref(), None)
        .map_err(|err| remediate_fs_error(err, &target.display_path))?;

    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: outcome.version,
        },
    );

    let path = ctx.fs.process_path(&target);
    let diffs = match &outcome.before {
        Some(before) => compute_hunk_diffs(&path, before, &outcome.after),
        None => Vec::new(),
    };
    let rendered = format_write_output(&path, outcome.operation);

    Ok(WriteToolOutcome {
        path,
        operation: outcome.operation,
        before: outcome.before,
        after: outcome.after,
        diffs,
        rendered,
    })
}

/// Execute the `edit` tool logic directly, returning structured [`EditToolOutcome`]
/// (`upstream/dsh/packages/fs/tool-fs/src/edit.ts:117-149`, `mutation-result.ts:16-23`).
pub fn execute_edit(ctx: &FsToolContext, input: &EditInput) -> Result<EditToolOutcome, FsError> {
    let resolve_opts = ctx.resolve_options();
    let target = ctx.fs.resolve(&input.file_path, &resolve_opts)?;
    let owner = ctx.current_owner();

    let result = (|| {
        let expected = match ctx.policy.as_ref() {
            Some(p) => Some(p.edit_intent(owner.as_ref(), &target)?),
            None => None,
        };
        ctx.fs.edit_text(
            &target,
            &FsEditRequest {
                old_string: input.old_string.clone(),
                new_string: input.new_string.clone(),
                replace_all: input.replace_all,
            },
            expected.as_ref(),
            None,
        )
    })();

    let outcome = result.map_err(|err| remediate_fs_error(err, &target.display_path))?;

    ctx.emit_observed(
        &target,
        FsObservation::Present {
            version: outcome.version,
        },
    );

    let path = ctx.fs.process_path(&target);
    let diffs = compute_hunk_diffs(&path, &outcome.before, &outcome.after);
    let rendered = format_edit_output(&path, input.replace_all);

    Ok(EditToolOutcome {
        path,
        before: outcome.before,
        after: outcome.after,
        diffs,
        rendered,
    })
}

/// Construct the full core filesystem toolset (`read`, `write`, `edit`, `apply_patch`),
/// all declaring `[Cap::Fs]` (`upstream/dsh/packages/fs/tool-fs/src/index.ts:81-114`).
pub fn fs_tools(ctx: FsToolContext) -> Vec<ToolDefinition> {
    vec![
        read_tool(ctx.clone()),
        write_tool(ctx.clone()),
        edit_tool(ctx.clone()),
        crate::patch::apply_patch_tool(ctx),
    ]
}

/// Construct the model-facing `read` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs/src/read.ts:91-226`).
pub fn read_tool(ctx: FsToolContext) -> ToolDefinition {
    ToolDefinition::new(
        "read",
        "Read a UTF-8 text file and return line-numbered content (requires Cap::Fs).",
        move |req| {
            let args = parse_args(req)?;
            let file_path = required_str(&args, "file_path")?;
            let offset = optional_i64(&args, "offset")?;
            let limit = optional_i64(&args, "limit")?;
            let input = parse_read_args(file_path, offset, limit, ctx.read_caps.limit)?;
            let outcome = execute_read(&ctx, &input).map_err(fs_error_to_tool_failure)?;
            let value = format_read_meta_json(&outcome);
            Ok(ToolExecutionSuccess::new(value, vec![outcome.rendered]))
        },
    )
    .with_declared_caps([Cap::Fs])
}

/// Construct the model-facing `write` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs/src/write.ts:65-153`).
pub fn write_tool(ctx: FsToolContext) -> ToolDefinition {
    ToolDefinition::new(
        "write",
        "Create or fully replace a UTF-8 text file (requires Cap::Fs).",
        move |req| {
            let args = parse_args(req)?;
            let file_path = required_str(&args, "file_path")?;
            let content = required_str(&args, "content")?;
            let input = parse_write_args(file_path, content)?;
            let outcome = execute_write(&ctx, &input).map_err(fs_error_to_tool_failure)?;
            let value = format_mutation_meta_json(
                &outcome.path,
                Some(outcome.operation),
                &outcome.diffs,
            );
            Ok(ToolExecutionSuccess::new(value, vec![outcome.rendered]))
        },
    )
    .with_declared_caps([Cap::Fs])
}

/// Construct the model-facing `edit` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs/src/edit.ts:77-170`).
pub fn edit_tool(ctx: FsToolContext) -> ToolDefinition {
    ToolDefinition::new(
        "edit",
        "Edit an existing UTF-8 text file by replacing literal text (requires Cap::Fs).",
        move |req| {
            let args = parse_args(req)?;
            let file_path = required_str(&args, "file_path")?;
            let old_string = required_str(&args, "old_string")?;
            let new_string = required_str(&args, "new_string")?;
            let replace_all = optional_bool(&args, "replace_all")?;
            let input = parse_edit_args(file_path, old_string, new_string, replace_all)?;
            let outcome = execute_edit(&ctx, &input).map_err(fs_error_to_tool_failure)?;
            let value = format_mutation_meta_json(&outcome.path, None, &outcome.diffs);
            Ok(ToolExecutionSuccess::new(value, vec![outcome.rendered]))
        },
    )
    .with_declared_caps([Cap::Fs])
}

fn args_error(message: &str) -> ToolFailure {
    ToolFailure::with_info(
        message.to_owned(),
        ToolErrorInfo::new("ToolArgsError", "INVALID_INPUT"),
    )
}

fn fs_error_to_tool_failure(err: FsError) -> ToolFailure {
    let mut info = ToolErrorInfo::new("FsError", err.code.as_str());
    if let Some(cause) = err.cause {
        info = info.with_reason(cause);
    }
    ToolFailure::with_info(err.message, info)
}

pub(crate) fn required_str<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
) -> Result<&'a str, ToolFailure> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| args_error(&format!("missing required argument `{key}`")))
}

fn optional_i64(map: &BTreeMap<String, String>, key: &str) -> Result<Option<i64>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(raw) => match raw.trim().parse::<i64>() {
            Ok(v) => Ok(Some(v)),
            Err(_) => Err(args_error(&format!("{key} must be a positive integer"))),
        },
    }
}

fn optional_bool(map: &BTreeMap<String, String>, key: &str) -> Result<Option<bool>, ToolFailure> {
    match map.get(key) {
        None => Ok(None),
        Some(v) if v == "true" => Ok(Some(true)),
        Some(v) if v == "false" => Ok(Some(false)),
        Some(other) => Err(args_error(&format!(
            "invalid {key}: expected boolean (`true` or `false`), got {other:?}"
        ))),
    }
}

pub(crate) fn parse_args(req: &ToolExecutionRequest) -> Result<BTreeMap<String, String>, ToolFailure> {
    match &req.arguments {
        ToolInput::Map(m) => Ok(m.clone()),
        ToolInput::Text(raw) => parse_json_args_object(raw),
    }
}

/// Pure-`std` JSON object argument parser accepting string, number, boolean, and null field values
/// (mirrors `harness-exec/src/bash_tool.rs` with zero third-party dependencies).
fn parse_json_args_object(input: &str) -> Result<BTreeMap<String, String>, ToolFailure> {
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    let skip_ws = |pos: &mut usize| {
        while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    let fail = |msg: &str| args_error(&format!("invalid JSON tool arguments: {msg}"));

    let parse_hex4 = |pos: &mut usize| -> Result<u16, ToolFailure> {
        if *pos + 4 > bytes.len() {
            return Err(fail("truncated \\u escape"));
        }
        let val = u16::from_str_radix(&input[*pos..*pos + 4], 16)
            .map_err(|_| fail("invalid \\u hex"))?;
        *pos += 4;
        Ok(val)
    };

    let parse_str = |pos: &mut usize| -> Result<String, ToolFailure> {
        skip_ws(pos);
        if bytes.get(*pos) != Some(&b'"') {
            return Err(fail("expected string"));
        }
        *pos += 1;
        let mut out = String::new();
        while *pos < bytes.len() {
            match bytes[*pos] {
                b'"' => {
                    *pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    *pos += 1;
                    let esc = *bytes.get(*pos).ok_or_else(|| fail("truncated escape"))?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = parse_hex4(pos)?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: expect trailing \uXXXX low surrogate.
                                if bytes.get(*pos) != Some(&b'\\')
                                    || bytes.get(*pos + 1) != Some(&b'u')
                                {
                                    return Err(fail("unpaired high surrogate"));
                                }
                                *pos += 2;
                                let low = parse_hex4(pos)?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(fail("invalid low surrogate"));
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| fail("invalid unicode scalar"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| fail("invalid unicode escape"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(fail("invalid escape sequence")),
                    }
                }
                _ => {
                    let ch = input[*pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| fail("unexpected end of string"))?;
                    out.push(ch);
                    *pos += ch.len_utf8();
                }
            }
        }
        Err(fail("unterminated string"))
    };

    skip_ws(&mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return Err(fail("expected JSON object `{...}`"));
    }
    pos += 1;
    let mut map = BTreeMap::new();
    skip_ws(&mut pos);
    if bytes.get(pos) == Some(&b'}') {
        pos += 1;
        skip_ws(&mut pos);
        if pos != bytes.len() {
            return Err(fail("trailing characters after object"));
        }
        return Ok(map);
    }

    loop {
        let key = parse_str(&mut pos)?;
        skip_ws(&mut pos);
        if bytes.get(pos) != Some(&b':') {
            return Err(fail("expected ':'"));
        }
        pos += 1;
        skip_ws(&mut pos);

        match bytes.get(pos) {
            Some(b'"') => {
                let val = parse_str(&mut pos)?;
                map.insert(key, val);
            }
            Some(b't') if bytes[pos..].starts_with(b"true") => {
                pos += 4;
                map.insert(key, "true".to_owned());
            }
            Some(b'f') if bytes[pos..].starts_with(b"false") => {
                pos += 5;
                map.insert(key, "false".to_owned());
            }
            Some(b'n') if bytes[pos..].starts_with(b"null") => {
                pos += 4;
                // Omitted optional field (equivalent to undefined).
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = pos;
                if bytes[pos] == b'-' {
                    pos += 1;
                }
                while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                    pos += 1;
                }
                if pos < bytes.len() && bytes[pos] == b'.' {
                    pos += 1;
                    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                }
                if pos < bytes.len() && matches!(bytes[pos], b'e' | b'E') {
                    pos += 1;
                    if pos < bytes.len() && matches!(bytes[pos], b'+' | b'-') {
                        pos += 1;
                    }
                    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
                        pos += 1;
                    }
                }
                map.insert(key, input[start..pos].to_owned());
            }
            _ => return Err(fail("unsupported or malformed JSON value")),
        }

        skip_ws(&mut pos);
        match bytes.get(pos) {
            Some(b',') => {
                pos += 1;
            }
            Some(b'}') => {
                pos += 1;
                skip_ws(&mut pos);
                if pos != bytes.len() {
                    return Err(fail("trailing characters after object"));
                }
                return Ok(map);
            }
            _ => return Err(fail("expected ',' or '}'")),
        }
    }
}

pub(crate) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_read_meta_json(outcome: &ReadToolOutcome) -> String {
    format!(
        "{{\"path\":{},\"offset\":{},\"returnedLines\":{},\"totalLines\":{},\"truncatedByBytes\":{}}}",
        json_escape(&outcome.path),
        outcome.offset,
        outcome.lines.len(),
        outcome.total_lines,
        outcome.truncated_by_bytes,
    )
}

fn format_mutation_meta_json(
    path: &str,
    operation: Option<FsWriteOperation>,
    diffs: &[FileDiff],
) -> String {
    let mut out = String::new();
    out.push('{');
    if let Some(op) = operation {
        out.push_str("\"operation\":");
        out.push_str(&json_escape(op.as_str()));
        out.push(',');
    }
    out.push_str("\"path\":");
    out.push_str(&json_escape(path));
    out.push_str(",\"diffs\":[");
    for (idx, d) in diffs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"path\":");
        out.push_str(&json_escape(&d.path));
        out.push_str(",\"oldText\":");
        match &d.old_text {
            Some(old) => out.push_str(&json_escape(old)),
            None => out.push_str("null"),
        }
        out.push_str(",\"newText\":");
        out.push_str(&json_escape(&d.new_text));
        out.push('}');
    }
    out.push_str("]}");
    out
}
