//! Read-only simulation of whole-patch effects; no internal read establishes model observation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/preflight.ts:1-159` (`Preflight`,
//!     `preflightPatch`: same-target check, no-follow `lstat` symlink-source check,
//!     read-only simulation across chained operations, observation/stale guards,
//!     full-content NUL rejection, `applyHunks` check with 80-char preview)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt` (UTF-8 character-safe 80-char truncation for
//!     hunk mismatch previews, never slicing mid-codepoint)

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::fs_patch::{apply_hunks, ApplyHunksResult};
use crate::patch::plan::{destination_intent, patch_failure, source_intent};
use crate::patch::types::{
    PatchFailure, PatchFailureCode, PatchRefusal, PlannedOperation, PlannedOperationKind,
};
use crate::tools::FsToolContext;
use crate::types::{
    FsEntryType, FsError, FsErrorCode, FsInfo, FsPathEntryType, FsResolveOptions, FsTarget,
    FsTargetKey, FsWriteIntent,
};

#[derive(Debug, Clone)]
struct SimulatedFile {
    exists: bool,
    info: Option<FsInfo>,
    content: Option<String>,
    touched: bool,
}

struct Preflight<'a> {
    ctx: &'a FsToolContext,
    abort: Option<Arc<AtomicBool>>,
    resolve_opts: FsResolveOptions,
    failure_path: String,
    states: HashMap<FsTargetKey, SimulatedFile>,
}

impl<'a> Preflight<'a> {
    fn new(ctx: &'a FsToolContext, abort: Option<Arc<AtomicBool>>) -> Self {
        let resolve_opts = FsResolveOptions {
            cwd: ctx.resolve_options().cwd,
            abort: abort.clone(),
        };
        Self {
            ctx,
            abort,
            resolve_opts,
            failure_path: String::new(),
            states: HashMap::new(),
        }
    }

    fn state(&mut self, target: &FsTarget) -> Result<SimulatedFile, FsError> {
        if let Some(known) = self.states.get(&target.target_key) {
            return Ok(known.clone());
        }
        let info = self.ctx.fs.stat(target, self.abort.as_deref())?;
        let state = SimulatedFile {
            exists: info.is_some(),
            info,
            content: None,
            touched: false,
        };
        self.states.insert(target.target_key.clone(), state.clone());
        Ok(state)
    }

    fn regular(&self, state: &SimulatedFile, target: &FsTarget) -> Result<(), FsError> {
        if let Some(ref info) = state.info {
            if info.entry_type != FsEntryType::File {
                return Err(FsError::new(
                    FsErrorCode::NotRegularFile,
                    format!("cannot modify \"{}\": not a regular file", target.display_path),
                    "regular file target",
                    info.entry_type.as_str(),
                    "harness-fs::patch::preflight::regular (dsh tool-fs/src/patch/preflight.ts:40-44)",
                    "target a regular file rather than a directory or special file",
                ));
            }
        }
        Ok(())
    }

    fn source(
        &self,
        state: &SimulatedFile,
        target: &FsTarget,
        verb: &str,
    ) -> Result<(), FsError> {
        let intent = if state.touched {
            None
        } else {
            source_intent(self.ctx, target, verb == "delete")?
        };
        if !state.exists {
            return Err(FsError::new(
                FsErrorCode::NotFound,
                format!("cannot {verb} \"{}\": not found", target.display_path),
                "existing regular file",
                "target does not exist",
                "harness-fs::patch::preflight::source (dsh tool-fs/src/patch/preflight.ts:48)",
                "check the file path or create the file before modifying/deleting it",
            ));
        }
        self.regular(state, target)?;
        if let Some(expected_version) = intent {
            let current_version = state.info.as_ref().map(|i| &i.version);
            if current_version != Some(&expected_version) {
                return Err(FsError::new(
                    FsErrorCode::StaleVersion,
                    format!(
                        "cannot {verb} \"{}\": file changed since it was read",
                        target.display_path
                    ),
                    "file version matching observed version",
                    "file version differs from observed version",
                    "harness-fs::patch::preflight::source (dsh tool-fs/src/patch/preflight.ts:50-52)",
                    "re-read the file to refresh its observed version before retrying",
                ));
            }
        }
        Ok(())
    }

    fn destination(&self, state: &SimulatedFile, target: &FsTarget) -> Result<(), FsError> {
        let intent = if state.touched {
            None
        } else {
            destination_intent(self.ctx, target)
        };
        self.regular(state, target)?;
        match intent {
            Some(FsWriteIntent::CreateIfAbsent) if state.exists => Err(FsError::new(
                FsErrorCode::NotObserved,
                format!(
                    "cannot overwrite existing \"{}\" without reading it first",
                    target.display_path
                ),
                "absent destination or prior read observation",
                "destination already exists and was not read",
                "harness-fs::patch::preflight::destination (dsh tool-fs/src/patch/preflight.ts:58-60)",
                "read the destination file first before overwriting it",
            )),
            Some(FsWriteIntent::ReplaceIfVersion { version })
                if !state.exists
                    || state.info.as_ref().map(|i| &i.version) != Some(&version) =>
            {
                Err(FsError::new(
                    FsErrorCode::StaleVersion,
                    format!(
                        "cannot write \"{}\": file changed since it was read",
                        target.display_path
                    ),
                    "file version matching observed version",
                    "destination absent or modified since observation",
                    "harness-fs::patch::preflight::destination (dsh tool-fs/src/patch/preflight.ts:61-63)",
                    "re-read the destination file before retrying",
                ))
            }
            _ => Ok(()),
        }
    }

    fn content(&mut self, target: &FsTarget) -> Result<String, FsError> {
        if let Some(Some(cached)) = self.states.get(&target.target_key).map(|s| &s.content) {
            return Ok(cached.clone());
        }
        let text = self.ctx.fs.read_text(target, self.abort.as_deref())?;
        // `read_text` samples only its leading 8192 bytes for NUL; mutation paths reject any NUL
        // (`upstream/dsh/packages/fs/tool-fs/src/patch/preflight.ts:69-70`).
        if text.contains('\0') {
            return Err(FsError::new(
                FsErrorCode::NotText,
                format!("cannot patch \"{}\": binary file", target.display_path),
                "UTF-8 text without NUL bytes",
                "NUL byte found in file content",
                "harness-fs::patch::preflight::content (dsh tool-fs/src/patch/preflight.ts:70)",
                "do not apply text patches to binary files",
            ));
        }
        let normalized = text.replace("\r\n", "\n");
        if let Some(entry) = self.states.get_mut(&target.target_key) {
            entry.content = Some(normalized.clone());
        }
        Ok(normalized)
    }

    fn publish(&mut self, target: &FsTarget, content: Option<String>) {
        self.states.insert(
            target.target_key.clone(),
            SimulatedFile {
                exists: content.is_some(),
                info: None,
                content,
                touched: true,
            },
        );
    }

    fn check(&mut self, operation: &PlannedOperation) -> Option<PatchFailure> {
        self.failure_path = operation.target.display_path.clone();
        match self.simulate(operation) {
            Ok(failure) => failure,
            Err(err) => Some(patch_failure(err, &self.failure_path)),
        }
    }

    fn simulate(&mut self, operation: &PlannedOperation) -> Result<Option<PatchFailure>, FsError> {
        if let PlannedOperationKind::Move { destination, .. } = &operation.kind {
            if operation.target.target_key == destination.target_key {
                return Err(FsError::new(
                    FsErrorCode::SameTarget,
                    format!("cannot move \"{}\" to itself", operation.target.display_path),
                    "distinct source and destination targets",
                    format!("both resolve to \"{}\"", operation.target.display_path),
                    "harness-fs::patch::preflight::simulate (dsh tool-fs/src/patch/preflight.ts:90-92)",
                    "choose a different move destination path",
                ));
            }
        }

        if matches!(
            operation.kind,
            PlannedOperationKind::Delete | PlannedOperationKind::Move { .. }
        ) {
            let info = self.ctx.fs.lstat(&operation.raw_path, &self.resolve_opts)?;
            if info
                .as_ref()
                .is_some_and(|i| i.entry_type == FsPathEntryType::Symlink)
            {
                let verb = operation.record.kind.as_str();
                return Ok(Some(PatchFailure {
                    code: PatchFailureCode::PatchSymlinkSource,
                    message: format!(
                        "cannot {verb} \"{}\": path is a symbolic link — operate on its target path instead",
                        operation.target.display_path
                    ),
                    hunk_line: None,
                }));
            }
        }

        let state = self.state(&operation.target)?;
        match &operation.kind {
            PlannedOperationKind::Add { content } => {
                self.destination(&state, &operation.target)?;
                self.publish(&operation.target, Some(content.clone()));
                Ok(None)
            }
            PlannedOperationKind::Delete => {
                self.source(&state, &operation.target, "delete")?;
                self.publish(&operation.target, None);
                Ok(None)
            }
            PlannedOperationKind::Update { hunks } => {
                self.source(&state, &operation.target, "edit")?;
                let content = self.content(&operation.target)?;
                match apply_hunks(&content, hunks) {
                    ApplyHunksResult::Ok { after } => {
                        self.publish(&operation.target, Some(after));
                        Ok(None)
                    }
                    ApplyHunksResult::Err { failure } => Ok(Some(format_hunk_mismatch(
                        &operation.target.display_path,
                        failure.hunk_line_number,
                        failure.stage.as_str(),
                        &failure.pattern,
                    ))),
                }
            }
            PlannedOperationKind::Move { destination, hunks } => {
                self.source(&state, &operation.target, "move")?;
                self.failure_path = destination.display_path.clone();
                let dst_state = self.state(destination)?;
                self.destination(&dst_state, destination)?;
                self.failure_path = operation.target.display_path.clone();

                let content = self.content(&operation.target)?;
                match apply_hunks(&content, hunks) {
                    ApplyHunksResult::Ok { after } => {
                        self.publish(destination, Some(after));
                        self.publish(&operation.target, None);
                        Ok(None)
                    }
                    ApplyHunksResult::Err { failure } => Ok(Some(format_hunk_mismatch(
                        &operation.target.display_path,
                        failure.hunk_line_number,
                        failure.stage.as_str(),
                        &failure.pattern,
                    ))),
                }
            }
        }
    }
}

fn format_hunk_mismatch(
    display_path: &str,
    hunk_line: usize,
    stage: &str,
    pattern: &[String],
) -> PatchFailure {
    let first = pattern.first().map(String::as_str).unwrap_or("");
    let preview = truncate_chars(first, 80);
    PatchFailure {
        code: PatchFailureCode::Fs(FsErrorCode::PatchMismatch),
        message: format!(
            "cannot patch \"{display_path}\": hunk at patch line {hunk_line} ({stage}) does not match — {preview}"
        ),
        hunk_line: Some(hunk_line),
    }
}

/// Truncate `text` to at most `max_chars` Unicode scalar values, appending `…` if truncated
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/preflight.ts:116-118`).
fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let prefix: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Collect every independent preflight refusal while simulating only admitted operations
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/preflight.ts:147-159`).
///
/// Any refusal forbids the commit phase and leaves the filesystem and observation state
/// completely untouched.
pub fn preflight_patch(
    ctx: &FsToolContext,
    operations: &[PlannedOperation],
    abort: Option<Arc<AtomicBool>>,
) -> Vec<PatchRefusal> {
    let mut preflight = Preflight::new(ctx, abort);
    let mut refusals = Vec::new();
    for operation in operations {
        if let Some(failure) = preflight.check(operation) {
            refusals.push(PatchRefusal {
                operation: operation.record.clone(),
                failure,
            });
        }
    }
    refusals
}
