//! Canonical patch results, typed refusals, model-facing rendering, and call/result
//! diff presentation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:23-38` (`APPLY_PATCH_GUIDANCE`,
//!     `APPLY_PATCH_DESCRIPTION`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:1-149` (`PatchToolValue`,
//!     `PatchToolError`, `patchToolValue`, `patchStopped`, `renderPatch`,
//!     `patchPresentationMeta`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:1-47`
//!     (`presentPatchCall`, `presentPatchResult`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured [`PatchToolError`] carrying
//!     `code`, `expected`, `found`, `location`, `fix_hint` alongside DSH `message` and
//!     optional `hunk_line`)

use std::collections::HashSet;
use std::fmt;

use harness_core::{ToolErrorInfo, ToolFailure};
use harness_types::HarnessError;

use crate::diff::{compute_hunk_diffs, FileDiff};
use crate::fs_patch::{parse_patch, PatchOperation};
use crate::patch::types::{
    PatchExecutionReport, PatchFailure, PatchFailureCode, PatchFileChange, PatchOperationKind,
    PatchOperationOutcome, PatchRefusal,
};
use crate::tools::json_escape;

/// Exact model guidance text from `upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:25-29`.
pub const APPLY_PATCH_GUIDANCE: &str = "Prefer apply_patch over separate edit calls for changes across files or separated regions. \
Give every hunk enough surrounding context lines to match one place in the current file. \
The whole patch is checked first (syntax, hunk matching, missing files) and a rejected patch changes nothing; \
once applying starts, operations run in order, stop at the first failure, and are not rolled back, so re-read affected files before retrying when needed.";

/// Exact tool description from `upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:31-32`.
pub const APPLY_PATCH_DESCRIPTION: &str = "Create, update, delete, or move UTF-8 text files with one patch; \
prefer it over multiple edit calls when a change spans several files or separated regions.";

/// Per-operation commit status (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatchToolOperationStatus {
    Completed,
    Failed,
    Unknown,
    Skipped,
}

impl PatchToolOperationStatus {
    /// Exact lowercase string matching DSH `'completed' | 'failed' | 'unknown' | 'skipped'`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::Skipped => "skipped",
        }
    }
}

impl fmt::Display for PatchToolOperationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Flattened per-operation record inside [`PatchToolValue`]
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:14-35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchToolOperation {
    pub index: usize,
    pub kind: PatchOperationKind,
    pub path: String,
    pub destination: Option<String>,
    pub patch_line: usize,
    pub status: PatchToolOperationStatus,
    pub code: Option<PatchFailureCode>,
    pub message: Option<String>,
    pub hunk_line: Option<usize>,
    pub changes: Option<Vec<PatchFileChange>>,
}

/// Canonical commit value shared by model rendering and diff presentation
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:9-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchToolValue {
    pub phase: &'static str,
    pub cancelled: bool,
    pub operations: Vec<PatchToolOperation>,
    pub affected_paths: Vec<String>,
}

/// Structured refusal error returned when a patch is rejected before any disk change
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:44-56`; AGENTS §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchToolError {
    /// Stable refusal code (`PATCH_SYNTAX`, `PATCH_SYMLINK_SOURCE`, or `FS_*`).
    pub code: PatchFailureCode,
    /// Exact upstream model-facing refusal message.
    pub message: String,
    /// Optional hunk line for `FS_PATCH_MISMATCH` refusals.
    pub hunk_line: Option<usize>,
    /// Underlying per-operation refusals (empty for syntax errors).
    pub refusals: Vec<PatchRefusal>,
    /// Expected precondition (AGENTS §6).
    pub expected: String,
    /// Observed violation (AGENTS §6).
    pub found: String,
    /// Crate/module symbol and upstream reference (AGENTS §6).
    pub location: String,
    /// Actionable remediation hint (AGENTS §6).
    pub fix_hint: String,
}

impl PatchToolError {
    fn from_syntax(failure: PatchFailure) -> Self {
        let found = failure.message.clone();
        Self {
            code: failure.code,
            message: failure.message,
            hunk_line: failure.hunk_line,
            refusals: Vec::new(),
            expected: "valid Codex-style patch wrapped in '*** Begin Patch' / '*** End Patch'"
                .to_owned(),
            found,
            location:
                "harness-fs::patch::output::patch_tool_value (dsh tool-fs/src/apply-patch-output.ts:66-68)"
                    .to_owned(),
            fix_hint: "fix the patch syntax at the reported line and retry".to_owned(),
        }
    }

    fn from_refusals(refusals: Vec<PatchRefusal>) -> Self {
        let first_code = refusals
            .first()
            .map(|r| r.failure.code)
            .unwrap_or(PatchFailureCode::PatchSyntax);
        let first_hunk_line = refusals.first().and_then(|r| r.failure.hunk_line);
        let lines: Vec<String> = refusals
            .iter()
            .map(|refusal| {
                format!(
                    "- operation {} ({} {}, patch line {}): {}",
                    refusal.operation.index + 1,
                    refusal.operation.kind,
                    refusal.operation.path,
                    refusal.operation.patch_line,
                    refusal.failure.message
                )
            })
            .collect();
        let message = format!(
            "Patch rejected before any change ({} problems):\n{}",
            refusals.len(),
            lines.join("\n")
        );
        let found = format!(
            "{} preflight/first-operation refusal(s); first code {}",
            refusals.len(),
            first_code
        );
        Self {
            code: first_code,
            message,
            hunk_line: first_hunk_line,
            refusals,
            expected: "all operations admitted by preflight and filesystem guards".to_owned(),
            found,
            location:
                "harness-fs::patch::output::patch_tool_value (dsh tool-fs/src/apply-patch-output.ts:51-73)"
                    .to_owned(),
            fix_hint: "resolve the listed operation failures (e.g. read unread files or update mismatched hunks) and retry"
                .to_owned(),
        }
    }

    /// Upstream error class name (`"PatchToolError"` for patch-specific codes, `"FsError"` for `FS_*`).
    pub const fn error_name(&self) -> &'static str {
        if self.code.is_patch_tool_code() {
            "PatchToolError"
        } else {
            "FsError"
        }
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            self.code.to_harness_error_code(),
            self.expected.clone(),
            format!("[{}] {}", self.code, self.message),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }

    /// Convert into a `harness-core` [`ToolFailure`] preserving upstream error name and code.
    pub fn to_tool_failure(&self) -> ToolFailure {
        let mut info = ToolErrorInfo::new(self.error_name(), self.code.as_str());
        if let Some(hunk_line) = self.hunk_line {
            info = info.with_reason(format!("hunkLine={hunk_line}"));
        }
        ToolFailure::with_info(self.message.clone(), info)
    }
}

impl fmt::Display for PatchToolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for PatchToolError {}

/// Convert an executor [`PatchExecutionReport`] into a canonical [`PatchToolValue`],
/// or return [`Err(PatchToolError)`] while no disk change exists
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:65-81`).
///
/// A commit whose first operation failed with zero disk changes while all remaining
/// operations were skipped rejects like a preflight refusal.
pub fn patch_tool_value(report: PatchExecutionReport) -> Result<PatchToolValue, PatchToolError> {
    match report {
        PatchExecutionReport::Syntax { failure } => Err(PatchToolError::from_syntax(failure)),
        PatchExecutionReport::Preflight { refusals } => Err(PatchToolError::from_refusals(refusals)),
        PatchExecutionReport::Commit {
            outcomes,
            affected_paths,
            cancelled,
        } => {
            let is_zero_change_first_failure = match outcomes.as_slice() {
                [PatchOperationOutcome::Failed { changes, .. }, rest @ ..]
                    if changes.is_empty()
                        && rest
                            .iter()
                            .all(|o| matches!(o, PatchOperationOutcome::Skipped { .. })) =>
                {
                    true
                }
                _ => false,
            };
            if is_zero_change_first_failure {
                let Some(PatchOperationOutcome::Failed {
                    operation, failure, ..
                }) = outcomes.into_iter().next()
                else {
                    unreachable!("checked non-empty Failed first outcome above");
                };
                return Err(PatchToolError::from_refusals(vec![PatchRefusal {
                    operation,
                    failure,
                }]));
            }

            let operations = outcomes
                .into_iter()
                .map(|outcome| match outcome {
                    PatchOperationOutcome::Completed { operation, changes } => PatchToolOperation {
                        index: operation.index,
                        kind: operation.kind,
                        path: operation.path,
                        destination: operation.destination,
                        patch_line: operation.patch_line,
                        status: PatchToolOperationStatus::Completed,
                        code: None,
                        message: None,
                        hunk_line: None,
                        changes: Some(changes),
                    },
                    PatchOperationOutcome::Failed {
                        operation,
                        failure,
                        changes,
                    } => PatchToolOperation {
                        index: operation.index,
                        kind: operation.kind,
                        path: operation.path,
                        destination: operation.destination,
                        patch_line: operation.patch_line,
                        status: PatchToolOperationStatus::Failed,
                        code: Some(failure.code),
                        message: Some(failure.message),
                        hunk_line: failure.hunk_line,
                        changes: Some(changes),
                    },
                    PatchOperationOutcome::Unknown { operation, failure } => PatchToolOperation {
                        index: operation.index,
                        kind: operation.kind,
                        path: operation.path,
                        destination: operation.destination,
                        patch_line: operation.patch_line,
                        status: PatchToolOperationStatus::Unknown,
                        code: Some(failure.code),
                        message: Some(failure.message),
                        hunk_line: failure.hunk_line,
                        changes: None,
                    },
                    PatchOperationOutcome::Skipped { operation } => PatchToolOperation {
                        index: operation.index,
                        kind: operation.kind,
                        path: operation.path,
                        destination: operation.destination,
                        patch_line: operation.patch_line,
                        status: PatchToolOperationStatus::Skipped,
                        code: None,
                        message: None,
                        hunk_line: None,
                        changes: None,
                    },
                })
                .collect();

            Ok(PatchToolValue {
                phase: "commit",
                cancelled,
                operations,
                affected_paths,
            })
        }
    }
}

/// Returns `true` when the patch was cancelled or did not complete every operation
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:88-90`).
pub fn patch_stopped(value: &PatchToolValue) -> bool {
    value.cancelled
        || value
            .operations
            .iter()
            .any(|op| op.status != PatchToolOperationStatus::Completed)
}

fn completed_lines(operations: &[PatchToolOperation]) -> Vec<String> {
    // Codex groups A/M/D, and records a completed move as M at its destination path
    // (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:92-96`).
    let mut lines = Vec::new();
    for (group_kind, prefix) in [
        (PatchOperationKind::Add, 'A'),
        (PatchOperationKind::Update, 'M'),
        (PatchOperationKind::Delete, 'D'),
    ] {
        for op in operations {
            if op.status != PatchToolOperationStatus::Completed {
                continue;
            }
            let effective_kind = if op.kind == PatchOperationKind::Move {
                PatchOperationKind::Update
            } else {
                op.kind
            };
            if effective_kind == group_kind {
                let path = op.destination.as_deref().unwrap_or(&op.path);
                lines.push(format!("{prefix} {path}"));
            }
        }
    }
    lines
}

/// Render completed paths and actionable stopped-operation diagnostics
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:103-127`).
pub fn render_patch(value: &PatchToolValue) -> String {
    if !patch_stopped(value) {
        if value.operations.is_empty() {
            return "Success. No operations in patch.".to_owned();
        }
        let mut lines = vec!["Success. Updated the following files:".to_owned()];
        lines.extend(completed_lines(&value.operations));
        return lines.join("\n");
    }

    let completed = value
        .operations
        .iter()
        .filter(|op| op.status == PatchToolOperationStatus::Completed)
        .count();
    let mut lines = vec![format!(
        "Patch stopped after {completed} of {} operations.",
        value.operations.len()
    )];
    if completed > 0 {
        lines.push("Completed:".to_owned());
        lines.extend(completed_lines(&value.operations));
    }

    for (status, title) in [
        (PatchToolOperationStatus::Failed, "Failed:"),
        (PatchToolOperationStatus::Unknown, "Outcome unknown:"),
        (PatchToolOperationStatus::Skipped, "Not executed:"),
    ] {
        let matching: Vec<&PatchToolOperation> = value
            .operations
            .iter()
            .filter(|op| op.status == status)
            .collect();
        if matching.is_empty() {
            continue;
        }
        lines.push(title.to_owned());
        for op in matching {
            let label = format!("- operation {} ({} {}", op.index + 1, op.kind, op.path);
            if status == PatchToolOperationStatus::Skipped {
                lines.push(format!("{label})"));
                continue;
            }
            let dest = match &op.destination {
                Some(d) => format!(" -> {d}"),
                None => String::new(),
            };
            let msg = op.message.as_deref().unwrap_or("");
            lines.push(format!("{label}{dest}, patch line {}): {msg}", op.patch_line));
            if status == PatchToolOperationStatus::Failed
                && op.kind == PatchOperationKind::Move
                && op.changes.as_ref().is_some_and(|c| !c.is_empty())
            {
                let dest_path = op.destination.as_deref().unwrap_or("");
                lines.push(format!(
                    "  destination {dest_path} was written; source {} remains",
                    op.path
                ));
            }
        }
    }

    lines.join("\n")
}

/// Serializable presentation metadata derived from a [`PatchToolValue`]
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:135-149`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPresentationMeta {
    pub diffs: Vec<FileDiff>,
    pub stopped: bool,
}

/// Derive contextual diff hunks only from known completed effects (including a partial
/// move destination). Creations and removals without a bounded basis store no diff
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-output.ts:135-149`).
pub fn patch_presentation_meta(value: &PatchToolValue) -> PatchPresentationMeta {
    let mut diffs = Vec::new();
    for op in &value.operations {
        if !matches!(
            op.status,
            PatchToolOperationStatus::Completed | PatchToolOperationStatus::Failed
        ) {
            continue;
        }
        let Some(changes) = op.changes.as_ref() else {
            continue;
        };
        for change in changes {
            let Some(ref before) = change.before else {
                continue;
            };
            match &change.after {
                None => diffs.push(FileDiff {
                    path: change.path.clone(),
                    old_text: Some(before.clone()),
                    new_text: String::new(),
                }),
                Some(after) => {
                    diffs.extend(compute_hunk_diffs(&change.path, before, after));
                }
            }
        }
    }
    PatchPresentationMeta {
        diffs,
        stopped: patch_stopped(value),
    }
}

/// One raw file location in a call preview
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchLocation {
    pub path: String,
}

/// Pure call preview produced without reading the filesystem
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:13-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchCallPreview {
    pub card: &'static str,
    pub title: String,
    pub diffs: Vec<FileDiff>,
    pub locations: Vec<PatchLocation>,
}

/// Result diff card presentation
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:43-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchResultPreview {
    pub card: &'static str,
    pub title: String,
    pub diffs: Vec<FileDiff>,
}

/// Preview the requested patch operations without resolving paths or touching disk
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:13-36`).
///
/// Returns `None` when the patch syntax is invalid.
pub fn present_patch_call(patch: &str) -> Option<PatchCallPreview> {
    let operations = parse_patch(patch).ok()?;
    let mut diffs = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut locations = Vec::new();

    for op in &operations {
        match op {
            PatchOperation::Add { path, content, .. } => {
                diffs.push(FileDiff {
                    path: path.clone(),
                    old_text: None,
                    new_text: content.clone(),
                });
                if seen_paths.insert(path.clone()) {
                    locations.push(PatchLocation { path: path.clone() });
                }
            }
            PatchOperation::Delete { path, .. } => {
                if seen_paths.insert(path.clone()) {
                    locations.push(PatchLocation { path: path.clone() });
                }
            }
            PatchOperation::Update {
                path,
                move_to,
                hunks,
                ..
            } => {
                let old_joined: String = hunks
                    .iter()
                    .flat_map(|h| h.old_lines.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("\n");
                let new_joined: String = hunks
                    .iter()
                    .flat_map(|h| h.new_lines.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join("\n");
                diffs.push(FileDiff {
                    path: path.clone(),
                    old_text: if old_joined.is_empty() {
                        None
                    } else {
                        Some(old_joined)
                    },
                    new_text: new_joined,
                });
                if seen_paths.insert(path.clone()) {
                    locations.push(PatchLocation { path: path.clone() });
                }
                if let Some(dest) = move_to {
                    if seen_paths.insert(dest.clone()) {
                        locations.push(PatchLocation { path: dest.clone() });
                    }
                }
            }
        }
    }

    let count = locations.len();
    let noun = if count == 1 { "file" } else { "files" };
    Some(PatchCallPreview {
        card: "diff",
        title: format!("Apply patch ({count} {noun})"),
        diffs,
        locations,
    })
}

/// Present applied patch diff metadata; failed or empty-diff results return `None`
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch-presentation.ts:43-47`).
pub fn present_patch_result(
    is_error: bool,
    meta: Option<&PatchPresentationMeta>,
) -> Option<PatchResultPreview> {
    if is_error {
        return None;
    }
    let meta = meta?;
    if meta.diffs.is_empty() {
        return None;
    }
    Some(PatchResultPreview {
        card: "diff",
        title: if meta.stopped {
            "Apply patch (stopped)".to_owned()
        } else {
            "Apply patch".to_owned()
        },
        diffs: meta.diffs.clone(),
    })
}

/// Pure-`std` JSON serializer for [`PatchToolValue`] + presentation metadata (`diffs`/`stopped`).
pub(crate) fn format_patch_tool_value_json(
    value: &PatchToolValue,
    meta: &PatchPresentationMeta,
) -> String {
    let mut out = String::new();
    out.push_str("{\"phase\":");
    out.push_str(&json_escape(value.phase));
    out.push_str(",\"cancelled\":");
    out.push_str(if value.cancelled { "true" } else { "false" });
    out.push_str(",\"stopped\":");
    out.push_str(if meta.stopped { "true" } else { "false" });
    out.push_str(",\"affectedPaths\":[");
    for (i, path) in value.affected_paths.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&json_escape(path));
    }
    out.push_str("],\"operations\":[");
    for (i, op) in value.operations.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"index\":");
        out.push_str(&op.index.to_string());
        out.push_str(",\"kind\":");
        out.push_str(&json_escape(op.kind.as_str()));
        out.push_str(",\"path\":");
        out.push_str(&json_escape(&op.path));
        if let Some(ref dest) = op.destination {
            out.push_str(",\"destination\":");
            out.push_str(&json_escape(dest));
        }
        out.push_str(",\"patchLine\":");
        out.push_str(&op.patch_line.to_string());
        out.push_str(",\"status\":");
        out.push_str(&json_escape(op.status.as_str()));
        if let Some(code) = op.code {
            out.push_str(",\"code\":");
            out.push_str(&json_escape(code.as_str()));
        }
        if let Some(ref msg) = op.message {
            out.push_str(",\"message\":");
            out.push_str(&json_escape(msg));
        }
        if let Some(hunk_line) = op.hunk_line {
            out.push_str(",\"hunkLine\":");
            out.push_str(&hunk_line.to_string());
        }
        if let Some(ref changes) = op.changes {
            out.push_str(",\"changes\":[");
            for (ci, ch) in changes.iter().enumerate() {
                if ci > 0 {
                    out.push(',');
                }
                out.push_str("{\"path\":");
                out.push_str(&json_escape(&ch.path));
                out.push_str(",\"before\":");
                match &ch.before {
                    Some(b) => out.push_str(&json_escape(b)),
                    None => out.push_str("null"),
                }
                out.push_str(",\"after\":");
                match &ch.after {
                    Some(a) => out.push_str(&json_escape(a)),
                    None => out.push_str("null"),
                }
                out.push('}');
            }
            out.push(']');
        }
        out.push('}');
    }
    out.push_str("],\"diffs\":[");
    for (i, d) in meta.diffs.iter().enumerate() {
        if i > 0 {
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
