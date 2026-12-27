//! Sequential provider commits with truthful partial results and uncertainty checks.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/execute.ts:1-123` (`unchanged`,
//!     `commitPatch`: sequential add/update/delete/move, stop at first failure without
//!     rollback, observation emission only on published effects, partial move reporting,
//!     uncertainty detection on `FS_ABORTED` and `FS_IO_ERROR`)

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::patch::plan::{destination_intent, mutation_targets, patch_failure, source_intent};
use crate::patch::types::{
    PatchExecutionReport, PatchFailure, PatchFileChange, PatchOperationOutcome, PlannedOperation,
    PlannedOperationKind,
};
use crate::seam::FileSystem;
use crate::tools::FsToolContext;
use crate::types::{FsError, FsErrorCode, FsInfo, FsMoveOptions, FsMoveSourceRemoval, FsObservation, FsTarget};

struct BeforeTarget {
    target: FsTarget,
    info: Option<FsInfo>,
}

/// Independently verify whether all mutated targets still carry their pre-operation versions
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/execute.ts:18-30`).
///
/// Always passes `abort = None` so a cancelled signal does not prevent settling the outcome.
fn targets_unchanged(fs: &dyn FileSystem, before: &[BeforeTarget]) -> bool {
    for entry in before {
        match fs.stat(&entry.target, None) {
            Ok(after) => {
                let after_ver = after.as_ref().map(|i| &i.version);
                let before_ver = entry.info.as_ref().map(|i| &i.version);
                if after_ver != before_ver {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// Commit a fully admitted plan sequentially; the first failure stops later operations
/// without rollback (`upstream/dsh/packages/fs/tool-fs/src/patch/execute.ts:42-123`).
pub fn commit_patch(
    ctx: &FsToolContext,
    operations: &[PlannedOperation],
    abort: Option<&AtomicBool>,
) -> PatchExecutionReport {
    let mut outcomes: Vec<PatchOperationOutcome> = operations
        .iter()
        .map(|op| PatchOperationOutcome::Skipped {
            operation: op.record.clone(),
        })
        .collect();
    let mut cancelled = false;

    for (index, operation) in operations.iter().enumerate() {
        if abort.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
            cancelled = true;
            break;
        }

        let mut started = false;
        let mut before: Vec<BeforeTarget> = Vec::new();
        let mut failure_path = operation.target.display_path.clone();
        let target = &operation.target;
        let record = operation.record.clone();

        let step_result: Result<PatchOperationOutcome, FsError> = (|| {
            for t in mutation_targets(operation) {
                let info = ctx.fs.stat(&t, abort)?;
                before.push(BeforeTarget { target: t, info });
            }

            match &operation.kind {
                PlannedOperationKind::Add { content } => {
                    let intent = destination_intent(ctx, target);
                    started = true;
                    let result = ctx.fs.write_text(target, content, intent.as_ref(), abort)?;
                    ctx.emit_observed(
                        target,
                        FsObservation::Present {
                            version: result.version,
                        },
                    );
                    Ok(PatchOperationOutcome::Completed {
                        operation: record.clone(),
                        changes: vec![PatchFileChange {
                            path: ctx.fs.process_path(target),
                            before: result.before,
                            after: Some(result.after),
                        }],
                    })
                }
                PlannedOperationKind::Update { hunks } => {
                    let intent = source_intent(ctx, target, false)?;
                    started = true;
                    let result = ctx.fs.patch_text(target, hunks, intent.as_ref(), abort)?;
                    ctx.emit_observed(
                        target,
                        FsObservation::Present {
                            version: result.version,
                        },
                    );
                    Ok(PatchOperationOutcome::Completed {
                        operation: record.clone(),
                        changes: vec![PatchFileChange {
                            path: ctx.fs.process_path(target),
                            before: Some(result.before),
                            after: Some(result.after),
                        }],
                    })
                }
                PlannedOperationKind::Delete => {
                    let intent = source_intent(ctx, target, true)?;
                    started = true;
                    let result = ctx.fs.delete_file(target, intent.as_ref(), abort)?;
                    ctx.emit_observed(target, FsObservation::Absent);
                    Ok(PatchOperationOutcome::Completed {
                        operation: record.clone(),
                        changes: vec![PatchFileChange {
                            path: ctx.fs.process_path(target),
                            before: result.before,
                            after: None,
                        }],
                    })
                }
                PlannedOperationKind::Move { destination, hunks } => {
                    let expected_source = source_intent(ctx, target, false)?;
                    failure_path = destination.display_path.clone();
                    let expected_destination = destination_intent(ctx, destination);
                    started = true;
                    let result = ctx.fs.move_file(
                        target,
                        destination,
                        &FsMoveOptions {
                            hunks: Some(hunks.clone()),
                            expected_source,
                            expected_destination,
                        },
                        abort,
                    )?;
                    let mut changes = vec![PatchFileChange {
                        path: ctx.fs.process_path(destination),
                        before: result.destination.before,
                        after: Some(result.destination.after),
                    }];
                    ctx.emit_observed(
                        destination,
                        FsObservation::Present {
                            version: result.destination.version,
                        },
                    );
                    match result.source_removal {
                        FsMoveSourceRemoval::Deleted => {
                            ctx.emit_observed(target, FsObservation::Absent);
                            changes.push(PatchFileChange {
                                path: ctx.fs.process_path(target),
                                before: result.source_before,
                                after: None,
                            });
                            Ok(PatchOperationOutcome::Completed {
                                operation: record.clone(),
                                changes,
                            })
                        }
                        FsMoveSourceRemoval::Retained(src_failure) => {
                            let err = FsError::new(
                                src_failure.code,
                                src_failure.message,
                                "removable move source file",
                                "destination published but source removal failed",
                                "harness-fs::patch::execute::commit_patch (dsh tool-fs/src/patch/execute.ts:99-101)",
                                "inspect source permissions and remove or reconcile the remaining source file",
                            );
                            Ok(PatchOperationOutcome::Failed {
                                operation: record.clone(),
                                failure: patch_failure(err, &target.display_path),
                                changes,
                            })
                        }
                    }
                }
            }
        })();

        let outcome = match step_result {
            Ok(outcome) => outcome,
            Err(err) => {
                let err_code = err.code;
                let failure = patch_failure(err, &failure_path);
                let uncertain = started
                    && (err_code == FsErrorCode::Aborted
                        || (err_code == FsErrorCode::IoError
                            && !targets_unchanged(ctx.fs.as_ref(), &before)));
                if uncertain {
                    PatchOperationOutcome::Unknown {
                        operation: record,
                        failure: PatchFailure {
                            code: failure.code,
                            message: format!(
                                "{} — re-read the affected files before retrying",
                                failure.message
                            ),
                            hunk_line: failure.hunk_line,
                        },
                    }
                } else {
                    PatchOperationOutcome::Failed {
                        operation: record,
                        failure,
                        changes: Vec::new(),
                    }
                }
            }
        };

        let is_completed = matches!(outcome, PatchOperationOutcome::Completed { .. });
        outcomes[index] = outcome;
        if !is_completed {
            cancelled = abort.is_some_and(|flag| flag.load(Ordering::SeqCst));
            break;
        }
    }

    let mut seen = HashSet::new();
    let mut affected_paths = Vec::new();
    for outcome in &outcomes {
        let changes = match outcome {
            PatchOperationOutcome::Completed { changes, .. }
            | PatchOperationOutcome::Failed { changes, .. } => changes.as_slice(),
            PatchOperationOutcome::Unknown { .. } | PatchOperationOutcome::Skipped { .. } => &[],
        };
        for change in changes {
            if seen.insert(change.path.clone()) {
                affected_paths.push(change.path.clone());
            }
        }
    }

    PatchExecutionReport::Commit {
        outcomes,
        affected_paths,
        cancelled,
    }
}
