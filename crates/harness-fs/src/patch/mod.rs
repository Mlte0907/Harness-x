//! Multi-file `apply_patch` executor (`plan` -> `preflight` -> `commit`) and model-facing
//! tool definition over [`crate::FileSystem`] and optional [`crate::ObservedStateGate`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/index.ts:1-38` (`executePatch`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:1-56` (`applyApplyPatchTool`:
//!     name `apply_patch`, required `input` parameter, guidance & description)
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/{types,plan,preflight,execute}.ts`
//!   - `upstream/dsh/packages/fs/tool-fs/src/{apply-patch-output,apply-patch-presentation}.ts`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]`, Invariant #2)
//!   - `upstream/blood-guide/style.txt:52` (grouped `patch/` directory for multi-file subsystem)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`)**:
//!   - Sandbox escalation fields (`ESCALATION_SCHEMA_FIELDS`) and `exec-host` routing are
//!     deferred to their dedicated batches (registered in `docs/tasks/M2-batch3.yaml`
//!     `known_differences`).

pub mod execute;
pub mod output;
pub mod plan;
pub mod preflight;
pub mod types;

use harness_caps::Cap;
use harness_core::{ToolDefinition, ToolExecutionSuccess};

use crate::tools::{parse_args, required_str, FsToolContext};

pub use execute::commit_patch;
pub use output::{
    patch_presentation_meta, patch_stopped, patch_tool_value, present_patch_call,
    present_patch_result, render_patch, PatchCallPreview, PatchLocation, PatchPresentationMeta,
    PatchResultPreview, PatchToolError, PatchToolOperation, PatchToolOperationStatus,
    PatchToolValue, APPLY_PATCH_DESCRIPTION, APPLY_PATCH_GUIDANCE,
};
pub use plan::{destination_intent, mutation_targets, patch_failure, plan_patch, source_intent};
pub use preflight::preflight_patch;
pub use types::{
    PatchExecutionReport, PatchExecutionRequest, PatchFailure, PatchFailureCode, PatchFileChange,
    PatchOperationKind, PatchOperationOutcome, PatchOperationRecord, PatchPlan, PatchRefusal,
    PlannedOperation, PlannedOperationKind,
};

/// Preflight a whole patch before sequential guarded mutations; business failures become
/// structured records in [`PatchExecutionReport`]
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/index.ts:24-38`).
pub fn execute_patch(
    ctx: &FsToolContext,
    request: &PatchExecutionRequest,
) -> PatchExecutionReport {
    let plan = match plan_patch(ctx, request) {
        Ok(plan) => plan,
        Err(parse_err) => {
            return PatchExecutionReport::Syntax {
                failure: PatchFailure {
                    code: PatchFailureCode::PatchSyntax,
                    message: parse_err.message,
                    hunk_line: None,
                },
            };
        }
    };

    let mut refusals = plan.refusals;
    refusals.extend(preflight_patch(ctx, &plan.operations, request.abort.clone()));
    refusals.sort_by_key(|refusal| refusal.operation.index);

    if !refusals.is_empty() {
        return PatchExecutionReport::Preflight { refusals };
    }

    commit_patch(ctx, &plan.operations, request.abort.as_deref())
}

/// Construct the model-facing `apply_patch` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs/src/apply-patch.ts:20-55`).
pub fn apply_patch_tool(ctx: FsToolContext) -> ToolDefinition {
    ToolDefinition::new("apply_patch", APPLY_PATCH_DESCRIPTION, move |req| {
        let args = parse_args(req)?;
        let input = required_str(&args, "input")?;
        let report = execute_patch(&ctx, &PatchExecutionRequest::new(input));
        let value = patch_tool_value(report).map_err(|err| err.to_tool_failure())?;
        let meta = patch_presentation_meta(&value);
        let rendered = render_patch(&value);
        let json_value = output::format_patch_tool_value_json(&value, &meta);
        Ok(ToolExecutionSuccess::new(json_value, vec![rendered]))
    })
    .with_declared_caps([Cap::Fs])
}
