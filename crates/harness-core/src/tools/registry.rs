//! `ToolRegistry` trait and `ToolsService` runtime with capability gating, pre/post decisions,
//! monotonic `ToolGuard` chain, and mandatory dispatch audit logging.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/tools/src/registry.ts:17-50` (`ToolRegistry` interface)
//!   - `upstream/dsh/packages/core/tools/src/index.ts:107-600` (`ToolsService`: `register`, `get`,
//!     `getAll`, `guard`, `checkGuards`, duplicate rejection)
//!   - `upstream/dsh/packages/core/tools/src/entries.ts:39-57` (`assertToolDefinition`, reserving
//!     `run_code`)
//!   - `upstream/dsh/packages/core/tools/src/pipeline.ts:310-345,550-635` (pre-execute policy,
//!     fail-closed `ask`, monotonic guards, post-execute `accept`/`block`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (deny-by-default `CapabilityGate` enforcement)
//!   - `docs/blood-design.md` §1, §2, §3 & `AGENTS.md` §4 Invariants #1, #2, #3
//! - **Own design (`own-design`)**:
//!   - Monotonic registration IDs so a `Disposable` returned by `register()` removes only its exact
//!     registration (matching `registry.ts:22`), alongside `unregister(name)` convenience.
//!   - Capability gate enforcement precedes pre-hooks, guards, and execution so an unapproved tool
//!     is always intercepted with `ErrorCode::CapabilityDenied` and never runs its body.
//!   - Internal `Mutex` is always dropped before executing tool handlers, hooks, guards, or the
//!     injected `ToolLogSink` to guarantee deadlock-free reentrancy.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::{
    ApprovalOutcome, ApprovalRequest, ApprovalRequestError, ApprovalService, Cap, CapabilityGate,
};
use harness_cordis::{Disposable, Service};
use harness_types::{ErrorCode, HarnessError};

use crate::tools::contracts::{
    tool_not_found_error, PostToolDecision, PreToolDecision, ToolDefinition, ToolDispatchError,
    ToolErrorInfo, ToolExecutionFailure, ToolExecutionRequest, ToolExecutionResult, ToolFailure,
    ToolGuardDenial, ToolMetadata, APPROVAL_CANCELLED, APPROVAL_ERROR_NAME, APPROVAL_REJECTED,
    APPROVAL_UNAVAILABLE, RUN_CODE_NAME, TOOL_ABORTED_BEFORE_DISPATCH,
};
use crate::tools::sink::{ToolDispatchOutcome, ToolDispatchRecord, ToolLogSink};

/// Tool registry contract mirroring `interface ToolRegistry`
/// (`upstream/dsh/packages/core/tools/src/registry.ts:17-50`).
pub trait ToolRegistry: Send + Sync {
    /// Register a tool definition; rejects duplicate, empty, or reserved (`run_code`) names.
    ///
    /// Returns an idempotent [`Disposable`] that removes exactly this registration.
    fn register(&self, tool: ToolDefinition) -> Result<Disposable, HarnessError>;

    /// Unregister the tool registered under `name`, returning `true` if one was removed.
    fn unregister(&self, name: &str) -> bool;

    /// Query one registered tool's metadata by name.
    fn get(&self, name: &str) -> Option<ToolMetadata>;

    /// Check whether a tool with `name` is currently registered.
    fn has(&self, name: &str) -> bool;

    /// List metadata for all currently registered tools in registration order.
    fn get_all(&self) -> Vec<ToolMetadata>;
}

type PreHookFn = Arc<dyn Fn(&ToolExecutionRequest) -> PreToolDecision + Send + Sync>;
type GuardFn = Arc<dyn Fn(&ToolExecutionRequest) -> Option<ToolGuardDenial> + Send + Sync>;
type PostHookFn =
    Arc<dyn Fn(&ToolExecutionRequest, &ToolExecutionResult) -> PostToolDecision + Send + Sync>;

struct RegisteredTool {
    reg_id: u64,
    definition: ToolDefinition,
}

#[derive(Default)]
struct ToolsState {
    /// Registered tools keyed by name; `order` preserves deterministic registration ordering.
    tools: BTreeMap<String, RegisteredTool>,
    order: Vec<String>,
    pre_hooks: BTreeMap<u64, PreHookFn>,
    guards: BTreeMap<u64, GuardFn>,
    post_hooks: BTreeMap<u64, PostHookFn>,
}

/// Core tool registry & capability-gated dispatch service.
///
/// Mirrors `class ToolsService extends Service implements ToolRegistry`
/// (`upstream/dsh/packages/core/tools/src/index.ts:107`).
#[derive(Clone)]
pub struct ToolsService {
    state: Arc<Mutex<ToolsState>>,
    next_id: Arc<AtomicU64>,
    sink: Arc<dyn ToolLogSink>,
    approval: Option<Arc<ApprovalService>>,
}

impl ToolsService {
    /// Construct a new [`ToolsService`] with a mandatory injected [`ToolLogSink`] (Invariant #1).
    pub fn new(sink: Arc<dyn ToolLogSink>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ToolsState::default())),
            next_id: Arc::new(AtomicU64::new(1)),
            sink,
            approval: None,
        }
    }

    /// Attach an [`ApprovalService`] seam so unauthorized tool calls and `PreToolDecision::Ask`
    /// requests consult the approval answerer chain (`M1-007`, Invariants #1 & #2).
    ///
    /// One-shot `ApprovalOutcome::AllowedOnce` permits ONLY the single call without writing any
    /// permanent `Grant` into the caller's `CapabilityGate`.
    pub fn with_approval(mut self, approval: Arc<ApprovalService>) -> Self {
        self.approval = Some(approval);
        self
    }

    /// Inspect the optional attached [`ApprovalService`].
    pub fn approval(&self) -> Option<&Arc<ApprovalService>> {
        self.approval.as_ref()
    }

    /// Number of currently registered tools.
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .expect("ToolsService state mutex poisoned")
            .tools
            .len()
    }

    /// Returns `true` when no tools are registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Register a pre-execute policy hook returning [`PreToolDecision`]
    /// (`upstream/dsh/packages/core/tools/src/contracts.ts:491`).
    ///
    /// Hooks run in registration order; the first non-`Allow` decision intercepts the call before
    /// guards or the tool body run. Returns an idempotent [`Disposable`] removing this hook.
    pub fn add_pre_hook<F>(&self, hook: F) -> Disposable
    where
        F: Fn(&ToolExecutionRequest) -> PreToolDecision + Send + Sync + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.state
            .lock()
            .expect("ToolsService state mutex poisoned")
            .pre_hooks
            .insert(id, Arc::new(hook));

        let state = Arc::clone(&self.state);
        Disposable::new(format!("tools.pre_hook({id})"), move || {
            state
                .lock()
                .expect("ToolsService state mutex poisoned")
                .pre_hooks
                .remove(&id);
            Ok(())
        })
    }

    /// Register a monotonic [`ToolGuardDenial`] guard evaluated after pre-execute policy and before
    /// the tool body (`upstream/dsh/packages/core/tools/src/index.ts:578`, `contracts.ts:527`).
    ///
    /// Because guards can only deny (`Some(denial)`) or abstain (`None`), guard ordering can never
    /// turn a denial back into permission. Returns an idempotent [`Disposable`] removing this guard.
    pub fn guard<F>(&self, guard: F) -> Disposable
    where
        F: Fn(&ToolExecutionRequest) -> Option<ToolGuardDenial> + Send + Sync + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.state
            .lock()
            .expect("ToolsService state mutex poisoned")
            .guards
            .insert(id, Arc::new(guard));

        let state = Arc::clone(&self.state);
        Disposable::new(format!("tools.guard({id})"), move || {
            state
                .lock()
                .expect("ToolsService state mutex poisoned")
                .guards
                .remove(&id);
            Ok(())
        })
    }

    /// Register a post-execute policy hook returning [`PostToolDecision`]
    /// (`upstream/dsh/packages/core/tools/src/contracts.ts:502`, `pipeline.ts:595`).
    ///
    /// Hooks run in registration order after the tool body returns. A `Block` decision converts the
    /// result into a failure carrying corrective feedback and halts further post-hooks.
    pub fn add_post_hook<F>(&self, hook: F) -> Disposable
    where
        F: Fn(&ToolExecutionRequest, &ToolExecutionResult) -> PostToolDecision
            + Send
            + Sync
            + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.state
            .lock()
            .expect("ToolsService state mutex poisoned")
            .post_hooks
            .insert(id, Arc::new(hook));

        let state = Arc::clone(&self.state);
        Disposable::new(format!("tools.post_hook({id})"), move || {
            state
                .lock()
                .expect("ToolsService state mutex poisoned")
                .post_hooks
                .remove(&id);
            Ok(())
        })
    }

    /// Dispatch a single tool invocation by name through deterministic capability/policy/guard
    /// rejections, optional [`ApprovalService`] one-shot approval seam, tool execution,
    /// post-execute decisions, and audit logging.
    ///
    /// Ordering & invariants:
    /// 1. Lookup tool -> missing tool records `Intercepted(UNKNOWN_TOOL)` to sink and returns
    ///    `Err(HarnessError { code: ErrorCode::NotFound, .. })`.
    /// 2. Missing `declared_caps` without an attached [`ApprovalService`] (Invariant #2) ->
    ///    records `Intercepted(CAPABILITY_DENIED)` and returns
    ///    `Err(HarnessError { code: ErrorCode::CapabilityDenied, .. })` immediately.
    /// 3. Deterministic static rejections BEFORE any interactive approval prompt (`M1-011` A2):
    ///    - Pre-execute policy (`PreToolDecision::Deny` / `Cancel`) skips approval & execution,
    ///      records `Intercepted`, and returns `Ok(ToolExecutionResult::Failure)`.
    ///      `PreToolDecision::Ask` decisions are deferred until deterministic checks pass.
    ///    - Monotonic `ToolGuard` chain -> first `Some(denial)` skips approval & execution,
    ///      records `Intercepted`, and returns `Ok(ToolExecutionResult::Failure)`.
    /// 4. Interactive approval seam (`M1-007`, Invariant #2) -> when `missing_caps` is non-empty
    ///    and an [`ApprovalService`] is attached, requests approval once; `AllowedOnce` permits
    ///    ONLY this call without writing any permanent `Grant`; `Rejected`/`Cancelled`/
    ///    `Unavailable`/answerer failure skips execution, records `Intercepted`, and returns
    ///    `Ok(ToolExecutionResult::Failure)` with the matching `APPROVAL_*` code.
    /// 5. Deferred `PreToolDecision::Ask` prompts -> consult attached [`ApprovalService`] (or
    ///    fail closed with `APPROVAL_UNAVAILABLE` if none).
    /// 6. Tool handler runs outside any internal lock -> `Success` or `Failure`.
    /// 7. Post-execute policy (`PostToolDecision`) -> `Accept` (optional content replacement) or
    ///    `Block` (converts outcome to `Failure` with corrective feedback).
    /// 8. Final outcome recorded to injected `ToolLogSink` (Invariant #1).
    pub fn dispatch(
        &self,
        request: &ToolExecutionRequest,
        gate: &CapabilityGate,
    ) -> Result<ToolExecutionResult, HarnessError> {
        self.dispatch_classified(request, gate)
            .map_err(ToolDispatchError::into_harness_error)
    }

    /// Like [`Self::dispatch`], returning [`ToolDispatchError`] so callers such as `AgentLoop`
    /// unambiguously distinguish tool-gate/lookup interceptions from fatal audit-sink failures
    /// (`M1-008` A3, Invariants #1 & #2).
    pub fn dispatch_classified(
        &self,
        request: &ToolExecutionRequest,
        gate: &CapabilityGate,
    ) -> Result<ToolExecutionResult, ToolDispatchError> {
        // Snapshot tool definition and hook chains under a brief lock, then release before running
        // any user callbacks or sink I/O.
        let (maybe_tool, available_names, pre_hooks, guards, post_hooks) = {
            let state = self
                .state
                .lock()
                .expect("ToolsService state mutex poisoned");
            let tool = state
                .tools
                .get(&request.tool_name)
                .map(|r| r.definition.clone());
            let names = if tool.is_none() {
                state.order.clone()
            } else {
                Vec::new()
            };
            let pre: Vec<PreHookFn> = state.pre_hooks.values().cloned().collect();
            let gs: Vec<GuardFn> = state.guards.values().cloned().collect();
            let post: Vec<PostHookFn> = state.post_hooks.values().cloned().collect();
            (tool, names, pre, gs, post)
        };

        // 1. Tool existence check (contracts.ts:407 ToolNotFoundError).
        let Some(tool) = maybe_tool else {
            let err = tool_not_found_error(&request.tool_name, &available_names);
            self.record_intercepted(request, "UNKNOWN_TOOL", err.to_string())
                .map_err(ToolDispatchError::AuditSinkFailed)?;
            return Err(ToolDispatchError::ToolNotFound(err));
        };

        // 2. Deny-by-default capability gate check (Invariant #2): compute missing capabilities.
        // When no `ApprovalService` is attached, fail immediately with `CapabilityDenied`
        // (deterministic, no approval prompt).
        let missing_caps: Vec<Cap> = tool
            .declared_caps()
            .iter()
            .copied()
            .filter(|&cap| gate.check(cap).is_err())
            .collect();
        if !missing_caps.is_empty() && self.approval.is_none() {
            let cap = missing_caps[0];
            let err = HarnessError::new(
                ErrorCode::CapabilityDenied,
                format!(
                    "approved Grant covering declared Cap::{cap} to dispatch tool `{}`",
                    tool.name()
                ),
                format!(
                    "tool `{}` requires Cap::{cap} which is denied for subject `{}` (granted caps: {:?})",
                    tool.name(),
                    gate.subject(),
                    gate.granted_caps()
                ),
                "harness-core::tools::ToolsService::dispatch (Invariant #2 / harness-caps)",
                format!(
                    "approve an explicit Grant containing Cap::{cap} for `{}` before dispatching `{}`",
                    gate.subject(),
                    tool.name()
                ),
            );
            self.record_intercepted(request, ErrorCode::CapabilityDenied.as_str(), err.to_string())
                .map_err(ToolDispatchError::AuditSinkFailed)?;
            return Err(ToolDispatchError::CapabilityDenied(err));
        }

        // 3. Deterministic static rejections BEFORE any approval prompt (`M1-011` A2):
        // Pre-execute `Deny` / `Cancel` and monotonic `ToolGuard` denials cannot grant permission
        // and short-circuit before consulting `ApprovalService`, avoiding prompting the user for
        // calls that are deterministically rejected. `PreToolDecision::Ask` decisions are deferred
        // until all deterministic checks pass.
        let mut deferred_asks: Vec<Option<String>> = Vec::new();
        for hook in &pre_hooks {
            match hook(request) {
                PreToolDecision::Allow => {}
                PreToolDecision::Deny { reason, info } => {
                    let code = info
                        .as_ref()
                        .map(|i| i.code.clone())
                        .unwrap_or_else(|| "PRE_TOOL_DENIED".to_owned());
                    self.record_intercepted(request, &code, reason.clone())
                        .map_err(ToolDispatchError::AuditSinkFailed)?;
                    let failure = ToolExecutionFailure::from_failure(ToolFailure {
                        message: reason,
                        info,
                    });
                    return Ok(ToolExecutionResult::Failure(failure));
                }
                PreToolDecision::Cancel => {
                    let reason = format!(
                        "tool \"{}\" was cancelled before dispatch",
                        request.tool_name
                    );
                    self.record_intercepted(request, TOOL_ABORTED_BEFORE_DISPATCH, reason.clone())
                        .map_err(ToolDispatchError::AuditSinkFailed)?;
                    let failure = ToolExecutionFailure::from_failure(ToolFailure::with_info(
                        reason,
                        ToolErrorInfo::new("AbortError", TOOL_ABORTED_BEFORE_DISPATCH),
                    ));
                    return Ok(ToolExecutionResult::Failure(failure));
                }
                PreToolDecision::Ask { reason } => {
                    deferred_asks.push(reason);
                }
            }
        }

        // Monotonic `ToolGuard` chain (contracts.ts:527, index.ts:588), evaluated before any
        // interactive approval prompt (`M1-011` A2).
        for guard in &guards {
            if let Some(denial) = guard(request) {
                let code = denial
                    .info
                    .as_ref()
                    .map(|i| i.code.clone())
                    .unwrap_or_else(|| "TOOL_GUARD_DENIED".to_owned());
                self.record_intercepted(request, &code, denial.reason.clone())
                    .map_err(ToolDispatchError::AuditSinkFailed)?;
                let failure = ToolExecutionFailure::from_failure(ToolFailure {
                    message: denial.reason,
                    info: denial.info,
                });
                return Ok(ToolExecutionResult::Failure(failure));
            }
        }

        // 4. Interactive approval seam for missing `declared_caps` (`M1-007`, Invariant #2).
        if !missing_caps.is_empty() {
            if let Some(ref approval) = self.approval {
                let cap_names: Vec<&str> = missing_caps.iter().map(|c| c.as_str()).collect();
                let reason = format!(
                    "tool `{}` requires ungranted capabilities {:?} for subject `{}`",
                    tool.name(),
                    cap_names,
                    gate.subject()
                );
                if let Some(failure) = self.request_approval_or_fail(approval, request, reason)? {
                    return Ok(ToolExecutionResult::Failure(failure));
                }
                // `AllowedOnce` grants ONLY this invocation; `gate` is borrowed immutably so no
                // permanent `Grant` is ever written.
            }
        }

        // 5. Deferred `PreToolDecision::Ask` prompts (fail closed if no approval service).
        for reason in deferred_asks {
            if let Some(ref approval) = self.approval {
                let ask_reason = reason.unwrap_or_else(|| {
                    format!("tool \"{}\" requires explicit approval", request.tool_name)
                });
                if let Some(failure) =
                    self.request_approval_or_fail(approval, request, ask_reason)?
                {
                    return Ok(ToolExecutionResult::Failure(failure));
                }
            } else {
                // Fail closed when no approval service is attached (pipeline.ts:552).
                let msg = reason.unwrap_or_else(|| {
                    format!(
                        "tool \"{}\" requires approval, but no approval channel is available",
                        request.tool_name
                    )
                });
                self.record_intercepted(request, APPROVAL_UNAVAILABLE, msg.clone())
                    .map_err(ToolDispatchError::AuditSinkFailed)?;
                let failure = ToolExecutionFailure::from_failure(ToolFailure::with_info(
                    msg,
                    ToolErrorInfo::new(APPROVAL_ERROR_NAME, APPROVAL_UNAVAILABLE),
                ));
                return Ok(ToolExecutionResult::Failure(failure));
            }
        }

        // 6. Execute tool body outside all locks.
        let mut result = match tool.invoke(request) {
            Ok(success) => ToolExecutionResult::Success(success),
            Err(failure) => ToolExecutionResult::Failure(ToolExecutionFailure::from_failure(failure)),
        };

        // 6. Post-execute policy chain (`PostToolDecision`, contracts.ts:502, pipeline.ts:595).
        for hook in &post_hooks {
            match hook(request, &result) {
                PostToolDecision::Accept {
                    replacement_content,
                } => {
                    if let Some(content) = replacement_content {
                        match &mut result {
                            ToolExecutionResult::Success(s) => s.content = content,
                            ToolExecutionResult::Failure(f) => f.content = content,
                        }
                    }
                }
                PostToolDecision::Block { feedback, info } => {
                    let message = if feedback.is_empty() {
                        format!("tool \"{}\" output blocked by post-execute policy", request.tool_name)
                    } else {
                        feedback.join("\n")
                    };
                    result = ToolExecutionResult::Failure(ToolExecutionFailure {
                        error: ToolFailure { message, info },
                        content: feedback,
                    });
                    break;
                }
            }
        }

        // 7. Commit final call + outcome to injected audit sink (Invariant #1).
        let outcome = match &result {
            ToolExecutionResult::Success(s) => ToolDispatchOutcome::Succeeded(s.clone()),
            ToolExecutionResult::Failure(f) => ToolDispatchOutcome::Failed(f.clone()),
        };
        let record = ToolDispatchRecord {
            call_id: request.call_id.clone(),
            tool_name: request.tool_name.clone(),
            arguments: request.arguments.clone(),
            outcome,
        };
        self.sink
            .record(&record)
            .map_err(ToolDispatchError::AuditSinkFailed)?;

        Ok(result)
    }

    /// Invoke the attached [`ApprovalService`] for `request`. Returns `Ok(None)` ONLY on
    /// `ApprovalOutcome::AllowedOnce`; returns `Ok(Some(failure))` after recording an intercepted
    /// tool audit entry on `Rejected`/`Cancelled`/`Unavailable`/answerer failure; propagates
    /// `Err(ToolDispatchError::AuditSinkFailed)` if either approval or tool audit sink fails.
    fn request_approval_or_fail(
        &self,
        approval: &ApprovalService,
        request: &ToolExecutionRequest,
        reason: String,
    ) -> Result<Option<ToolExecutionFailure>, ToolDispatchError> {
        let approval_req = ApprovalRequest::new(request.tool_name.clone())
            .with_call_id(request.call_id.clone())
            .with_reason(reason);
        match approval.request_classified(&approval_req) {
            Ok(outcome) if outcome.is_granted() => Ok(None),
            Ok(outcome) => {
                let (code, msg) = match outcome {
                    ApprovalOutcome::Rejected => (
                        APPROVAL_REJECTED,
                        format!("tool \"{}\" approval was rejected", request.tool_name),
                    ),
                    ApprovalOutcome::Cancelled => (
                        APPROVAL_CANCELLED,
                        format!("tool \"{}\" approval was cancelled", request.tool_name),
                    ),
                    ApprovalOutcome::Unavailable => (
                        APPROVAL_UNAVAILABLE,
                        format!(
                            "tool \"{}\" requires approval, but no approval answerer was available",
                            request.tool_name
                        ),
                    ),
                    ApprovalOutcome::AllowedOnce => unreachable!("is_granted() handled above"),
                };
                self.record_intercepted(request, code, msg.clone())
                    .map_err(ToolDispatchError::AuditSinkFailed)?;
                Ok(Some(ToolExecutionFailure::from_failure(
                    ToolFailure::with_info(msg, ToolErrorInfo::new(APPROVAL_ERROR_NAME, code)),
                )))
            }
            Err(ApprovalRequestError::AnswererFailed { error, .. }) => {
                let msg = format!(
                    "tool \"{}\" approval failed closed (answerer error): {}",
                    request.tool_name, error
                );
                self.record_intercepted(request, APPROVAL_UNAVAILABLE, msg.clone())
                    .map_err(ToolDispatchError::AuditSinkFailed)?;
                Ok(Some(ToolExecutionFailure::from_failure(
                    ToolFailure::with_info(
                        msg,
                        ToolErrorInfo::new(APPROVAL_ERROR_NAME, APPROVAL_UNAVAILABLE),
                    ),
                )))
            }
            Err(ApprovalRequestError::InvalidRequest(error)) => {
                let msg = format!(
                    "tool \"{}\" approval request invalid: {}",
                    request.tool_name, error
                );
                self.record_intercepted(request, APPROVAL_UNAVAILABLE, msg.clone())
                    .map_err(ToolDispatchError::AuditSinkFailed)?;
                Ok(Some(ToolExecutionFailure::from_failure(
                    ToolFailure::with_info(
                        msg,
                        ToolErrorInfo::new(APPROVAL_ERROR_NAME, APPROVAL_UNAVAILABLE),
                    ),
                )))
            }
            Err(ApprovalRequestError::AuditSinkFailed(sink_err)) => {
                Err(ToolDispatchError::AuditSinkFailed(sink_err))
            }
        }
    }

    fn record_intercepted(
        &self,
        request: &ToolExecutionRequest,
        code: &str,
        reason: String,
    ) -> Result<(), HarnessError> {
        let record = ToolDispatchRecord {
            call_id: request.call_id.clone(),
            tool_name: request.tool_name.clone(),
            arguments: request.arguments.clone(),
            outcome: ToolDispatchOutcome::Intercepted {
                code: code.to_owned(),
                reason: reason.clone(),
            },
        };
        self.sink.record(&record).map_err(|sink_err| {
            HarnessError::new(
                sink_err.code,
                sink_err.expected,
                format!(
                    "{} [original interception: code={}, tool=`{}`, reason={}]",
                    sink_err.found, code, request.tool_name, reason
                ),
                format!(
                    "{} -> harness-core::tools::ToolsService::record_intercepted",
                    sink_err.location
                ),
                format!(
                    "{} (dispatch remained fail-closed; original interception `{code}` was preserved)",
                    sink_err.fix_hint
                ),
            )
        })
    }
}

impl ToolRegistry for ToolsService {
    fn register(&self, tool: ToolDefinition) -> Result<Disposable, HarnessError> {
        let name = tool.name().trim();
        if name.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty tool name",
                format!("{:?}", tool.name()),
                "harness-core::tools::ToolsService::register (upstream: packages/core/tools/src/entries.ts:39)",
                "provide a non-empty tool name in `ToolDefinition::new(...)`",
            ));
        }
        if name != tool.name() {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("trimmed tool name `{name}` without leading/trailing whitespace"),
                format!("{:?}", tool.name()),
                "harness-core::tools::ToolsService::register",
                format!("remove leading/trailing whitespace and register as `{name}`"),
            ));
        }
        if name == RUN_CODE_NAME {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("tool name other than reserved `{RUN_CODE_NAME}`"),
                format!("reserved tool name \"{RUN_CODE_NAME}\""),
                "harness-core::tools::ToolsService::register (upstream: packages/core/tools/src/entries.ts:55)",
                "choose a distinct tool name; `run_code` is reserved for the PTC program entry",
            ));
        }

        let reg_id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let name_owned = tool.name().to_owned();

        {
            let mut state = self
                .state
                .lock()
                .expect("ToolsService state mutex poisoned");
            if state.tools.contains_key(&name_owned) {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("unique tool name `{name_owned}` not already registered"),
                    format!("tool \"{name_owned}\" is already registered"),
                    "harness-core::tools::ToolsService::register (upstream: packages/core/tools/src/index.ts:53,164)",
                    format!("unregister `{name_owned}` first or register under a different tool name"),
                ));
            }
            state.tools.insert(
                name_owned.clone(),
                RegisteredTool {
                    reg_id,
                    definition: tool,
                },
            );
            state.order.push(name_owned.clone());
        }

        let state = Arc::clone(&self.state);
        let remove_name = name_owned.clone();
        Ok(Disposable::new(
            format!("tools.register(\"{name_owned}\")"),
            move || {
                let mut guard = state.lock().expect("ToolsService state mutex poisoned");
                let should_remove = guard
                    .tools
                    .get(&remove_name)
                    .is_some_and(|entry| entry.reg_id == reg_id);
                if should_remove {
                    guard.tools.remove(&remove_name);
                    guard.order.retain(|n| n != &remove_name);
                }
                Ok(())
            },
        ))
    }

    fn unregister(&self, name: &str) -> bool {
        let mut state = self
            .state
            .lock()
            .expect("ToolsService state mutex poisoned");
        let removed = state.tools.remove(name).is_some();
        if removed {
            state.order.retain(|n| n != name);
        }
        removed
    }

    fn get(&self, name: &str) -> Option<ToolMetadata> {
        let state = self
            .state
            .lock()
            .expect("ToolsService state mutex poisoned");
        state.tools.get(name).map(|entry| entry.definition.metadata())
    }

    fn has(&self, name: &str) -> bool {
        self.state
            .lock()
            .expect("ToolsService state mutex poisoned")
            .tools
            .contains_key(name)
    }

    fn get_all(&self) -> Vec<ToolMetadata> {
        let state = self
            .state
            .lock()
            .expect("ToolsService state mutex poisoned");
        state
            .order
            .iter()
            .filter_map(|name| state.tools.get(name).map(|e| e.definition.metadata()))
            .collect()
    }
}

impl Service for ToolsService {
    fn name(&self) -> &str {
        "tools"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::contracts::{ToolExecutionSuccess, ToolInput};
    use crate::tools::sink::{FnToolSink, MemoryToolSink};
    use harness_caps::{Cap, Grant, SimHost};
    use harness_cordis::Context;
    use harness_log::{ActiveSession, MemoryLog, SessionEvent};
    use harness_types::{SessionId, ToolCallId};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    fn req(id: &str, name: &str, arg: &str) -> ToolExecutionRequest {
        ToolExecutionRequest::new(ToolCallId::new(id).unwrap(), name, arg)
    }

    #[test]
    fn register_duplicate_query_and_unregister_with_exact_disposer_identity() {
        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(sink);

        // Register first tool.
        let disp_a = svc
            .register(
                ToolDefinition::new("echo", "Echo input text", |r| {
                    Ok(ToolExecutionSuccess::text(r.arguments.to_log_string()))
                })
                .with_declared_caps([]),
            )
            .unwrap();
        assert!(svc.has("echo"));
        assert_eq!(svc.len(), 1);
        assert_eq!(svc.get("echo").unwrap().description, "Echo input text");

        // Duplicate name rejected with structured InvalidInput.
        let dup_err = svc
            .register(ToolDefinition::new("echo", "Duplicate", |_| {
                Ok(ToolExecutionSuccess::text("dup"))
            }))
            .unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::InvalidInput);
        assert!(dup_err.found.contains("already registered"));

        // Reserved `run_code` name rejected (entries.ts:55).
        let reserved_err = svc
            .register(ToolDefinition::new(RUN_CODE_NAME, "Reserved", |_| {
                Ok(ToolExecutionSuccess::text("no"))
            }))
            .unwrap_err();
        assert_eq!(reserved_err.code, ErrorCode::InvalidInput);

        // Register second tool and verify registration order preserved in `get_all`.
        let _disp_b = svc
            .register(ToolDefinition::new("read_file", "Read a file", |_| {
                Ok(ToolExecutionSuccess::text("data"))
            }).with_declared_caps([Cap::Fs]))
            .unwrap();
        let all: Vec<String> = svc.get_all().into_iter().map(|m| m.name).collect();
        assert_eq!(all, vec!["echo", "read_file"]);

        // Unregister by name, re-register `echo`, and verify old disposer does NOT remove new registration.
        assert!(svc.unregister("echo"));
        assert!(!svc.has("echo"));
        assert!(!svc.unregister("echo"));

        let disp_a2 = svc
            .register(ToolDefinition::new("echo", "Echo v2", |_| {
                Ok(ToolExecutionSuccess::text("v2"))
            }))
            .unwrap();
        disp_a.dispose().unwrap();
        assert!(svc.has("echo"), "stale disposer must not remove newer registration");
        assert_eq!(svc.get("echo").unwrap().description, "Echo v2");

        // New disposer removes it cleanly and idempotently.
        disp_a2.dispose().unwrap();
        disp_a2.dispose().unwrap();
        assert!(!svc.has("echo"));
    }

    #[test]
    fn unknown_tool_returns_structured_not_found_and_records_intercepted_audit() {
        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let gate = CapabilityGate::deny_all("agent");

        let err = svc
            .dispatch(&req("call-1", "nonexistent", "{}"), &gate)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.found.contains("UNKNOWN_TOOL"));
        assert!(err.found.contains("nonexistent"));

        let records = sink.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tool_name, "nonexistent");
        assert!(matches!(
            &records[0].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == "UNKNOWN_TOOL"
        ));
    }

    #[test]
    fn unauthorized_tool_is_intercepted_without_executing_and_authorized_tool_runs() {
        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let executions = Arc::new(AtomicUsize::new(0));

        let count = Arc::clone(&executions);
        svc.register(
            ToolDefinition::new("write_file", "Write file to workspace", move |r| {
                count.fetch_add(1, Ordering::SeqCst);
                Ok(ToolExecutionSuccess::text(format!(
                    "wrote:{}",
                    r.arguments.to_log_string()
                )))
            })
            .with_declared_caps([Cap::Fs]),
        )
        .unwrap();

        // 1. Deny-all gate intercepts dispatch with CapabilityDenied; body MUST NOT run!
        let deny_gate = CapabilityGate::deny_all("agent-untrusted");
        let err = svc
            .dispatch(&req("call-deny", "write_file", "hello"), &deny_gate)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        assert!(err.found.contains("Fs"));
        assert_eq!(
            executions.load(Ordering::SeqCst),
            0,
            "unauthorized tool body must never execute"
        );

        // 2. Wrong capability grant (Cap::Clock instead of Cap::Fs) still denied!
        let clock_only = CapabilityGate::from_grants("agent-clock", [Grant::direct([Cap::Clock])]);
        let err2 = svc
            .dispatch(&req("call-wrong-cap", "write_file", "hello"), &clock_only)
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::CapabilityDenied);
        assert_eq!(executions.load(Ordering::SeqCst), 0);

        // 3. Explicit Grant covering Cap::Fs allows execution and succeeds!
        let fs_gate = CapabilityGate::from_grants("agent-fs", [Grant::direct([Cap::Fs])]);
        let res = svc
            .dispatch(&req("call-ok", "write_file", "hello"), &fs_gate)
            .unwrap();
        assert!(res.is_success());
        assert_eq!(res.as_success().unwrap().value, "wrote:hello");
        assert_eq!(executions.load(Ordering::SeqCst), 1);

        // All three calls (2 intercepted + 1 succeeded) were logged in order (Invariant #1).
        let records = sink.records();
        assert_eq!(records.len(), 3);
        assert!(matches!(
            &records[0].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == "CAPABILITY_DENIED"
        ));
        assert!(matches!(
            &records[1].outcome,
            ToolDispatchOutcome::Intercepted { code, .. } if code == "CAPABILITY_DENIED"
        ));
        assert!(matches!(&records[2].outcome, ToolDispatchOutcome::Succeeded(_)));
    }

    #[test]
    fn pre_decision_monotonic_guard_and_post_decision_enforce_policy_and_log_everything() {
        let sink = Arc::new(MemoryToolSink::new());
        let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
        let ran = Arc::new(AtomicBool::new(false));
        let ran_flag = Arc::clone(&ran);

        svc.register(ToolDefinition::new("run_cmd", "Run safe command", move |r| {
            ran_flag.store(true, Ordering::SeqCst);
            let cmd = r
                .arguments
                .as_map()
                .and_then(|m| m.get("cmd"))
                .cloned()
                .unwrap_or_else(|| r.arguments.to_log_string());
            if cmd == "fail" {
                Err(ToolFailure::with_info(
                    "command exited non-zero",
                    ToolErrorInfo::new("ExecError", "NON_ZERO_EXIT"),
                ))
            } else {
                Ok(ToolExecutionSuccess::text(format!("out:{cmd}")))
            }
        }))
        .unwrap();

        // Pre-hook: Deny "rm -rf", Cancel "abort", Ask "sudo", Allow others.
        let _pre = svc.add_pre_hook(|r| match r.arguments.as_text() {
            Some("rm -rf") => PreToolDecision::deny_with_info(
                "destructive command forbidden",
                ToolErrorInfo::new("PolicyError", "POLICY_DENY"),
            ),
            Some("abort") => PreToolDecision::Cancel,
            Some("sudo") => PreToolDecision::ask("elevated command requires user approval"),
            _ => PreToolDecision::Allow,
        });

        // Monotonic guard: denies "secret-leak" even though pre-hook allowed it!
        let _guard = svc.guard(|r| {
            if r.arguments.as_text() == Some("secret-leak") {
                Some(ToolGuardDenial::with_info(
                    "blocked by secret-leak guard",
                    ToolErrorInfo::new("GuardError", "SECRET_LEAK"),
                ))
            } else {
                None
            }
        });

        // Post-hook: redacts "token" output or blocks "forbidden-out".
        let _post = svc.add_post_hook(|_r, res| {
            if let Some(s) = res.as_success() {
                if s.value.contains("forbidden-out") {
                    return PostToolDecision::block(
                        vec!["output violated DLP policy".to_owned()],
                        Some(ToolErrorInfo::new("DlpError", "DLP_BLOCK")),
                    );
                }
                if s.value.contains("token") {
                    return PostToolDecision::replace_content(vec!["[REDACTED]".to_owned()]);
                }
            }
            PostToolDecision::accept()
        });

        let gate = CapabilityGate::deny_all("pure-agent");

        // 1. Pre-hook Deny -> body NOT invoked, returns Failure with reason, logged as Intercepted.
        let r_deny = svc.dispatch(&req("c1", "run_cmd", "rm -rf"), &gate).unwrap();
        assert!(r_deny.is_error());
        assert_eq!(r_deny.as_failure().unwrap().error.message, "destructive command forbidden");
        assert!(!ran.load(Ordering::SeqCst));

        // 2. Pre-hook Cancel -> body NOT invoked, ABORTED_BEFORE_DISPATCH.
        let r_cancel = svc.dispatch(&req("c2", "run_cmd", "abort"), &gate).unwrap();
        assert!(r_cancel.is_error());
        assert_eq!(
            r_cancel.as_failure().unwrap().error.info.as_ref().unwrap().code,
            TOOL_ABORTED_BEFORE_DISPATCH
        );
        assert!(!ran.load(Ordering::SeqCst));

        // 3. Pre-hook Ask -> fails closed with APPROVAL_UNAVAILABLE, body NOT invoked.
        let r_ask = svc.dispatch(&req("c3", "run_cmd", "sudo"), &gate).unwrap();
        assert!(r_ask.is_error());
        assert_eq!(
            r_ask.as_failure().unwrap().error.info.as_ref().unwrap().code,
            APPROVAL_UNAVAILABLE
        );
        assert!(!ran.load(Ordering::SeqCst));

        // 4. Monotonic Guard denial -> body NOT invoked, returns Failure with guard reason.
        let r_guard = svc
            .dispatch(&req("c4", "run_cmd", "secret-leak"), &gate)
            .unwrap();
        assert!(r_guard.is_error());
        assert_eq!(
            r_guard.as_failure().unwrap().error.message,
            "blocked by secret-leak guard"
        );
        assert!(!ran.load(Ordering::SeqCst));

        // 5. Allowed call succeeds with post-hook content redaction.
        let r_ok = svc.dispatch(&req("c5", "run_cmd", "token"), &gate).unwrap();
        assert!(r_ok.is_success());
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(r_ok.content(), &["[REDACTED]"]);

        // 6. Post-hook Block turns success into Failure.
        let r_block = svc
            .dispatch(&req("c6", "run_cmd", "forbidden-out"), &gate)
            .unwrap();
        assert!(r_block.is_error());
        assert_eq!(
            r_block.as_failure().unwrap().error.message,
            "output violated DLP policy"
        );

        // 7. Tool handler returning Err(ToolFailure) produces ToolExecutionResult::Failure.
        let map_req = ToolExecutionRequest::new(
            ToolCallId::new("c7").unwrap(),
            "run_cmd",
            ToolInput::map([("cmd", "fail")]),
        );
        let r_fail = svc.dispatch(&map_req, &gate).unwrap();
        assert!(r_fail.is_error());
        assert_eq!(
            r_fail.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "NON_ZERO_EXIT"
        );

        // All 7 dispatches left audit records in the sink!
        assert_eq!(sink.len(), 7);
    }

    #[test]
    fn fn_tool_sink_bridges_into_harness_log_and_cordis_service_registration_works() {
        let clock = SimHost::new(42_000);
        let session = Arc::new(Mutex::new(Some(
            ActiveSession::start(
                SessionId::new("sess-tools").unwrap(),
                MemoryLog::new(),
                clock,
            )
            .unwrap(),
        )));

        let session_for_sink = Arc::clone(&session);
        let sink = Arc::new(FnToolSink::new(move |rec| {
            let mut guard = session_for_sink.lock().unwrap();
            let active = guard.as_mut().expect("session still active");
            active.record_tool_call(
                rec.call_id.clone(),
                rec.tool_name.clone(),
                rec.arguments.to_log_string(),
            )?;
            Ok(())
        }));

        let tools = ToolsService::new(sink);
        tools
            .register(ToolDefinition::new("ping", "Ping tool", |_| {
                Ok(ToolExecutionSuccess::text("pong"))
            }))
            .unwrap();

        // ToolsService implements harness_cordis::Service (`name() == "tools"`).
        let root = Context::root();
        let _disp = root.provide_service(tools).unwrap();
        let located = root.locate::<ToolsService>("tools").unwrap();
        let gate = CapabilityGate::deny_all("agent");
        let res = located.dispatch(&req("call-ping", "ping", "hi"), &gate).unwrap();
        assert_eq!(res.as_success().unwrap().value, "pong");

        let active = session.lock().unwrap().take().unwrap();
        let closed = active.finish().unwrap();
        let events = closed.replay().unwrap();
        assert_eq!(events.len(), 3);
        assert!(matches!(
            &events[1],
            SessionEvent::ToolCallRecorded { tool_name, arguments, .. }
                if tool_name == "ping" && arguments == "hi"
        ));
    }

    #[test]
    fn a2_intercepted_dispatch_preserves_original_reason_when_sink_fails_fail_closed() {
        let failing_sink = Arc::new(FnToolSink::new(|_rec| {
            Err(HarnessError::new(
                ErrorCode::IoError,
                "audit sink writable",
                "simulated disk full on tool sink",
                "test::a2::sink",
                "free disk space",
            ))
        }));
        let svc = ToolsService::new(failing_sink);
        let executed = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&executed);
        svc.register(
            ToolDefinition::new("secret_tool", "Needs Fs cap", move |_| {
                flag.store(true, Ordering::SeqCst);
                Ok(ToolExecutionSuccess::text("should never run"))
            })
            .with_declared_caps([Cap::Fs]),
        )
        .unwrap();

        // 1. CapabilityDenied interception + failing sink -> fails closed AND preserves CAPABILITY_DENIED reason.
        let gate = CapabilityGate::deny_all("untrusted");
        let err = svc
            .dispatch(&req("c-cap", "secret_tool", "arg"), &gate)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::IoError);
        assert!(err.found.contains("simulated disk full on tool sink"));
        assert!(
            err.found.contains("CAPABILITY_DENIED"),
            "original interception code missing: {}",
            err.found
        );
        assert!(
            err.found.contains("secret_tool") && err.found.contains("Fs"),
            "original interception details missing: {}",
            err.found
        );
        assert!(!executed.load(Ordering::SeqCst), "must remain fail-closed");

        // 2. PreToolDecision::Ask fail-closed interception + failing sink -> preserves APPROVAL_UNAVAILABLE.
        let fs_gate = CapabilityGate::from_grants("agent", [Grant::direct([Cap::Fs])]);
        let _pre = svc.add_pre_hook(|_| PreToolDecision::ask("needs explicit human consent"));
        let err_ask = svc
            .dispatch(&req("c-ask", "secret_tool", "arg"), &fs_gate)
            .unwrap_err();
        assert_eq!(err_ask.code, ErrorCode::IoError);
        assert!(err_ask.found.contains(APPROVAL_UNAVAILABLE));
        assert!(err_ask.found.contains("needs explicit human consent"));
        assert!(!executed.load(Ordering::SeqCst), "must remain fail-closed");
    }

    #[test]
    fn m1_007_approval_seam_allows_once_without_permanent_grant_and_blocks_other_outcomes() {
        use harness_caps::{
            AnswererReply, ApprovalAuditEvent, ApprovalLogSink, FnApprovalAnswerer,
            MemoryApprovalSink,
        };
        use std::collections::VecDeque;

        let tool_sink = Arc::new(MemoryToolSink::new());
        let approval_sink = Arc::new(MemoryApprovalSink::new());
        let scripted = Arc::new(Mutex::new(VecDeque::from([
            Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
            Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
            Ok(AnswererReply::Outcome(ApprovalOutcome::Cancelled)),
            Ok(AnswererReply::Outcome(ApprovalOutcome::Unavailable)),
        ])));
        let scripted_c = Arc::clone(&scripted);
        let approval = Arc::new(
            ApprovalService::new(Arc::clone(&approval_sink) as Arc<dyn ApprovalLogSink>)
                .with_answerer(Arc::new(FnApprovalAnswerer::new(move |_| {
                    scripted_c
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(Ok(AnswererReply::Delegate))
                }))),
        );

        let svc = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>)
            .with_approval(approval);
        let runs = Arc::new(AtomicUsize::new(0));
        let runs_c = Arc::clone(&runs);
        svc.register(
            ToolDefinition::new("write_disk", "Needs Fs", move |_| {
                runs_c.fetch_add(1, Ordering::SeqCst);
                Ok(ToolExecutionSuccess::text("written"))
            })
            .with_declared_caps([Cap::Fs]),
        )
        .unwrap();

        let gate = CapabilityGate::deny_all("agent");
        // 1. AllowedOnce permits ONLY this invocation; `gate` still has caps = [].
        let r1 = svc.dispatch(&req("c1", "write_disk", "a"), &gate).unwrap();
        assert!(r1.is_success());
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        assert!(gate.granted_caps().is_empty(), "allowed-once must never write a permanent Grant");

        // 2. Second call MUST ask again; Rejected blocks execution and returns APPROVAL_REJECTED.
        let r2 = svc.dispatch(&req("c2", "write_disk", "b"), &gate).unwrap();
        assert!(r2.is_error());
        assert_eq!(
            r2.as_failure().unwrap().error.info.as_ref().unwrap().code,
            APPROVAL_REJECTED
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // 3. Cancelled blocks execution and returns APPROVAL_CANCELLED.
        let r3 = svc.dispatch(&req("c3", "write_disk", "c"), &gate).unwrap();
        assert!(r3.is_error());
        assert_eq!(
            r3.as_failure().unwrap().error.info.as_ref().unwrap().code,
            APPROVAL_CANCELLED
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // 4. Unavailable blocks execution and returns APPROVAL_UNAVAILABLE.
        let r4 = svc.dispatch(&req("c4", "write_disk", "d"), &gate).unwrap();
        assert!(r4.is_error());
        assert_eq!(
            r4.as_failure().unwrap().error.info.as_ref().unwrap().code,
            APPROVAL_UNAVAILABLE
        );
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // Approval sink recorded 4 strict asked/decided pairs (8 events).
        let a_events = approval_sink.events();
        assert_eq!(a_events.len(), 8);
        assert!(matches!(
            &a_events[1],
            ApprovalAuditEvent::Decided {
                outcome: ApprovalOutcome::AllowedOnce,
                ..
            }
        ));
        assert!(matches!(
            &a_events[3],
            ApprovalAuditEvent::Decided {
                outcome: ApprovalOutcome::Rejected,
                ..
            }
        ));
        assert!(matches!(
            &a_events[5],
            ApprovalAuditEvent::Decided {
                outcome: ApprovalOutcome::Cancelled,
                ..
            }
        ));
        assert!(matches!(
            &a_events[7],
            ApprovalAuditEvent::Decided {
                outcome: ApprovalOutcome::Unavailable,
                ..
            }
        ));
        // Tool sink recorded 1 succeeded + 3 intercepted records.
        assert_eq!(tool_sink.len(), 4);
    }

    #[test]
    fn m1_011_a2_static_deny_and_tool_guard_reject_before_approval_answerer_runs() {
        use harness_caps::{
            AnswererReply, ApprovalLogSink, FnApprovalAnswerer, MemoryApprovalSink,
        };

        let tool_sink = Arc::new(MemoryToolSink::new());
        let approval_sink = Arc::new(MemoryApprovalSink::new());
        let answerer_calls = Arc::new(AtomicUsize::new(0));
        let answerer_calls_c = Arc::clone(&answerer_calls);

        let approval = Arc::new(
            ApprovalService::new(Arc::clone(&approval_sink) as Arc<dyn ApprovalLogSink>)
                .with_answerer(Arc::new(FnApprovalAnswerer::new(move |_| {
                    answerer_calls_c.fetch_add(1, Ordering::SeqCst);
                    Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce))
                }))),
        );

        let svc = ToolsService::new(Arc::clone(&tool_sink) as Arc<dyn ToolLogSink>)
            .with_approval(approval);
        let body_calls = Arc::new(AtomicUsize::new(0));
        let body_calls_c = Arc::clone(&body_calls);

        svc.register(
            ToolDefinition::new("write_disk", "Needs Fs", move |r| {
                body_calls_c.fetch_add(1, Ordering::SeqCst);
                Ok(ToolExecutionSuccess::text(format!(
                    "wrote:{}",
                    r.arguments.to_log_string()
                )))
            })
            .with_declared_caps([Cap::Fs]),
        )
        .unwrap();

        let _ask_hook = svc.add_pre_hook(|r| {
            if r.arguments.as_text() == Some("ask-then-guard") {
                PreToolDecision::ask("ask before guard")
            } else {
                PreToolDecision::Allow
            }
        });
        let _deny_hook = svc.add_pre_hook(|r| {
            if r.arguments.as_text() == Some("forbidden-pre") {
                PreToolDecision::deny_with_info(
                    "statically denied by pre-hook",
                    ToolErrorInfo::new("PolicyError", "STATIC_PRE_DENY"),
                )
            } else {
                PreToolDecision::Allow
            }
        });
        let _guard = svc.guard(|r| {
            if matches!(
                r.arguments.as_text(),
                Some("forbidden-guard") | Some("ask-then-guard")
            ) {
                Some(ToolGuardDenial::with_info(
                    "statically denied by monotonic guard",
                    ToolErrorInfo::new("GuardError", "STATIC_GUARD_DENY"),
                ))
            } else {
                None
            }
        });

        let deny_gate = CapabilityGate::deny_all("agent");

        // 1. PreToolDecision::Deny on unauthorized tool rejects BEFORE calling approval answerer.
        let r1 = svc
            .dispatch(&req("c1", "write_disk", "forbidden-pre"), &deny_gate)
            .unwrap();
        assert!(r1.is_error());
        assert_eq!(
            r1.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "STATIC_PRE_DENY"
        );
        assert_eq!(answerer_calls.load(Ordering::SeqCst), 0);
        assert_eq!(approval_sink.len(), 0);
        assert_eq!(body_calls.load(Ordering::SeqCst), 0);

        // 2. Monotonic ToolGuard on unauthorized tool rejects BEFORE calling approval answerer.
        let r2 = svc
            .dispatch(&req("c2", "write_disk", "forbidden-guard"), &deny_gate)
            .unwrap();
        assert!(r2.is_error());
        assert_eq!(
            r2.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "STATIC_GUARD_DENY"
        );
        assert_eq!(answerer_calls.load(Ordering::SeqCst), 0);
        assert_eq!(approval_sink.len(), 0);
        assert_eq!(body_calls.load(Ordering::SeqCst), 0);

        // 3. Earlier PreToolDecision::Ask + ToolGuard denial on authorized tool STILL skips answerer!
        let fs_gate = CapabilityGate::from_grants("agent", [Grant::direct([Cap::Fs])]);
        let r3 = svc
            .dispatch(&req("c3", "write_disk", "ask-then-guard"), &fs_gate)
            .unwrap();
        assert!(r3.is_error());
        assert_eq!(
            r3.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "STATIC_GUARD_DENY"
        );
        assert_eq!(answerer_calls.load(Ordering::SeqCst), 0);
        assert_eq!(approval_sink.len(), 0);
        assert_eq!(body_calls.load(Ordering::SeqCst), 0);

        // 4. Non-denied unauthorized call reaches approval seam, allows once, and leaves gate empty.
        let r4 = svc
            .dispatch(&req("c4", "write_disk", "ok-path"), &deny_gate)
            .unwrap();
        assert!(r4.is_success());
        assert_eq!(r4.as_success().unwrap().value, "wrote:ok-path");
        assert_eq!(answerer_calls.load(Ordering::SeqCst), 1);
        assert_eq!(approval_sink.len(), 2);
        assert_eq!(body_calls.load(Ordering::SeqCst), 1);
        assert!(deny_gate.granted_caps().is_empty());
    }
}
