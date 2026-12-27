//! Patch parsing and target identity resolution shared by preflight and sequential commits.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:1-117` (`planPatch`,
//!     `sourceIntent`, `destinationIntent`, `patchFailure`, `mutationTargets`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/session-cwd.ts:17-25` (`sessionResolveOptions`)
//! - **Own design (`own-design`)**:
//!   - Uses [`FsToolContext`] directly (including `session_cwd` and optional
//!     `ObservedStateGate`) rather than Cordis `ctx.waterfall` events or `FsSandboxController`.

use std::collections::HashMap;

use crate::diff::remediate_fs_error;
use crate::fs_patch::{parse_patch, PatchOperation, PatchParseError};
use crate::patch::types::{
    PatchExecutionRequest, PatchFailure, PatchFailureCode, PatchOperationKind,
    PatchOperationRecord, PatchPlan, PatchRefusal, PlannedOperation, PlannedOperationKind,
};
use crate::tools::FsToolContext;
use crate::types::{FsError, FsResolveOptions, FsTarget, FsTargetKey, FsVersion, FsWriteIntent};

/// Resolve every parsed operation relative to the session working directory without
/// dropping repeated aliases or splitting moves
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:23-68`).
///
/// Repeated canonical targets share the first resolved [`FsTarget`]. Path resolution
/// failures are recorded in `PatchPlan::refusals` using raw patch spelling for any
/// unresolved endpoint while remaining operations continue resolving.
pub fn plan_patch(
    ctx: &FsToolContext,
    request: &PatchExecutionRequest,
) -> Result<PatchPlan, PatchParseError> {
    let parsed = parse_patch(&request.patch)?;
    let resolve_opts = FsResolveOptions {
        cwd: ctx.resolve_options().cwd,
        abort: request.abort.clone(),
    };

    let mut targets: HashMap<FsTargetKey, FsTarget> = HashMap::new();
    let mut resolve_shared = |path: &str| -> Result<FsTarget, FsError> {
        let target = ctx.fs.resolve(path, &resolve_opts)?;
        if let Some(prior) = targets.get(&target.target_key) {
            return Ok(prior.clone());
        }
        targets.insert(target.target_key.clone(), target.clone());
        Ok(target)
    };

    let mut result = PatchPlan {
        operations: Vec::new(),
        refusals: Vec::new(),
    };

    for (index, operation) in parsed.into_iter().enumerate() {
        match operation {
            PatchOperation::Add {
                path,
                line_number,
                content,
            } => {
                let mut record = PatchOperationRecord {
                    index,
                    kind: PatchOperationKind::Add,
                    path: path.clone(),
                    destination: None,
                    patch_line: line_number,
                };
                match resolve_shared(&path) {
                    Ok(target) => {
                        record.path = target.display_path.clone();
                        result.operations.push(PlannedOperation {
                            record,
                            target,
                            raw_path: path,
                            kind: PlannedOperationKind::Add { content },
                        });
                    }
                    Err(err) => {
                        result.refusals.push(PatchRefusal {
                            operation: record,
                            failure: patch_failure(err, &path),
                        });
                    }
                }
            }
            PatchOperation::Delete { path, line_number } => {
                let mut record = PatchOperationRecord {
                    index,
                    kind: PatchOperationKind::Delete,
                    path: path.clone(),
                    destination: None,
                    patch_line: line_number,
                };
                match resolve_shared(&path) {
                    Ok(target) => {
                        record.path = target.display_path.clone();
                        result.operations.push(PlannedOperation {
                            record,
                            target,
                            raw_path: path,
                            kind: PlannedOperationKind::Delete,
                        });
                    }
                    Err(err) => {
                        result.refusals.push(PatchRefusal {
                            operation: record,
                            failure: patch_failure(err, &path),
                        });
                    }
                }
            }
            PatchOperation::Update {
                path,
                line_number,
                move_to,
                hunks,
            } => {
                let kind = if move_to.is_some() {
                    PatchOperationKind::Move
                } else {
                    PatchOperationKind::Update
                };
                let mut record = PatchOperationRecord {
                    index,
                    kind,
                    path: path.clone(),
                    destination: move_to.clone(),
                    patch_line: line_number,
                };
                let target = match resolve_shared(&path) {
                    Ok(t) => t,
                    Err(err) => {
                        result.refusals.push(PatchRefusal {
                            operation: record,
                            failure: patch_failure(err, &path),
                        });
                        continue;
                    }
                };
                record.path = target.display_path.clone();

                match move_to {
                    None => {
                        result.operations.push(PlannedOperation {
                            record,
                            target,
                            raw_path: path,
                            kind: PlannedOperationKind::Update { hunks },
                        });
                    }
                    Some(raw_dest) => match resolve_shared(&raw_dest) {
                        Ok(destination) => {
                            record.destination = Some(destination.display_path.clone());
                            result.operations.push(PlannedOperation {
                                record,
                                target,
                                raw_path: path,
                                kind: PlannedOperationKind::Move { destination, hunks },
                            });
                        }
                        Err(err) => {
                            // Source display_path is retained while unresolvable destination keeps raw spelling
                            // (`upstream/dsh/packages/fs/tool-fs/tests/patch/resolution.spec.ts:22-35`).
                            result.refusals.push(PatchRefusal {
                                operation: record,
                                failure: patch_failure(err, &raw_dest),
                            });
                        }
                    },
                }
            }
        }
    }

    Ok(result)
}

/// Obtain a source guard without recording an observation
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:78-82`).
///
/// Returns `Ok(None)` when no observation policy is mounted (bare unconditional provider).
pub fn source_intent(
    ctx: &FsToolContext,
    target: &FsTarget,
    is_delete: bool,
) -> Result<Option<FsVersion>, FsError> {
    let Some(ref policy) = ctx.policy else {
        return Ok(None);
    };
    let owner = ctx.current_owner();
    let version = if is_delete {
        policy.delete_intent(owner.as_ref(), target)?
    } else {
        policy.edit_intent(owner.as_ref(), target)?
    };
    Ok(Some(version))
}

/// Obtain a write guard without recording an observation
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:91-93`).
///
/// Returns `None` when no observation policy is mounted (bare unconditional provider).
pub fn destination_intent(ctx: &FsToolContext, target: &FsTarget) -> Option<FsWriteIntent> {
    let policy = ctx.policy.as_ref()?;
    let owner = ctx.current_owner();
    Some(policy.write_intent(owner.as_ref(), target))
}

/// Preserve filesystem codes while applying the model-facing error remediation policy
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:103-108`).
pub fn patch_failure(error: FsError, display_path: &str) -> PatchFailure {
    let mapped = remediate_fs_error(error, display_path);
    PatchFailure {
        code: PatchFailureCode::Fs(mapped.code),
        message: mapped.message,
        hunk_line: None,
    }
}

/// List all targets the operation can mutate, with destination first for a move
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/plan.ts:115-117`).
pub fn mutation_targets(operation: &PlannedOperation) -> Vec<FsTarget> {
    match &operation.kind {
        PlannedOperationKind::Move { destination, .. } => {
            vec![destination.clone(), operation.target.clone()]
        }
        PlannedOperationKind::Add { .. }
        | PlannedOperationKind::Update { .. }
        | PlannedOperationKind::Delete => vec![operation.target.clone()],
    }
}
