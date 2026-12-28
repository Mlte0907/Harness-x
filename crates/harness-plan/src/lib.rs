//! `harness-plan` — pure-std plan-mode projection fold, selection state
//! machine, review classification, and `exit_plan_mode` tool pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/plan/plan-mode/src/types.ts:1-43`
//!     (`PlanProjection`, `PlanUnitState`, `plan` projection key)
//!   - `upstream/dsh/packages/plan/plan-mode/src/error.ts:1-32`
//!     (`PlanModeErrorCode`, `PlanModeError`)
//!   - `upstream/dsh/packages/plan/plan-mode/src/index.ts:1-514`
//!     (`resolveConfig`, `planProjectionDefinition`, `/plan` command,
//!     `exit_plan_mode` tool, `set`/`onBoundary` selection commit)
//!   - `upstream/dsh/packages/plan/plan-mode/src/client.ts:1-10` (type re-export only)
//! - **Blood discipline** (`blood 0.0.23`): AGENTS.md §4 invariants #1
//!   (committed mode is the logged `plan/mode` state; selections commit only
//!   on accepted step boundaries), #2 (`declared_caps = []` default; leaving
//!   plan mode never changes sandbox/approval policy), #4 (pending intent is
//!   consumed exactly once at the boundary); `upstream/blood-guide/ownership.txt:42-48`,
//!   `effects.txt:5-23`, `packages.txt:15-30`.
//! - **Deferred** (recorded in `docs/tasks/M2-batch13.yaml`): client/live
//!   wiring — Cordis service, session append, system-prompt sections,
//!   user-questions channel, per-agent exit-tool admission. This crate is
//!   the pure logic those seams will call; appends are modelled as returned
//!   [`PlanEffect`]s the host must durably apply.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
use harness_core::tools::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};

/// Model-facing exit tool name (`index.ts:51`).
pub const EXIT_PLAN_MODE: &str = "exit_plan_mode";
/// Review question id (`index.ts:60`).
pub const REVIEW_ID: &str = "plan-review";
/// Approve option label (`index.ts:63`).
pub const APPROVE_LABEL: &str = "Approve";
/// Keep-planning option label (`index.ts:66`).
pub const KEEP_PLANNING_LABEL: &str = "Keep planning";

const EXIT_DESCRIPTION: &str = "Use only in plan mode. Present your plan for the user's review and, on approval, leave plan mode. The user may approve (carry out the plan from your next step) or keep planning — their feedback comes back in the tool result; revise and present again.";

/// Typed plan-mode failure codes (`error.ts:12-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanModeErrorCode {
    PlanNotActive,
    PlanReviewInterrupted,
    PlanRevisionRequested,
    PlanStateUnavailable,
}
impl PlanModeErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PlanNotActive => "PLAN_NOT_ACTIVE",
            Self::PlanReviewInterrupted => "PLAN_REVIEW_INTERRUPTED",
            Self::PlanRevisionRequested => "PLAN_REVISION_REQUESTED",
            Self::PlanStateUnavailable => "PLAN_STATE_UNAVAILABLE",
        }
    }
}

/// Structured plan-mode error (AGENTS.md §6; `error.ts:19-32`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanModeError {
    pub code: PlanModeErrorCode,
    pub message: String,
    pub expected: String,
    pub found: String,
    pub location: &'static str,
    pub fix_hint: &'static str,
}
impl PlanModeError {
    fn new(
        code: PlanModeErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location: "harness-plan (upstream: packages/plan/plan-mode/src/index.ts)",
            fix_hint,
        }
    }
    pub fn as_str(&self) -> &'static str {
        self.code.as_str()
    }
}
impl std::fmt::Display for PlanModeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}
impl std::error::Error for PlanModeError {}

/// Deployment-owned plan guidance (`index.ts:54-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanModeConfig {
    pub section: String,
}

/// Validate deployment guidance (`index.ts:89-102` `resolveConfig`): missing,
/// blank, or unknown fields fail at load rather than being ignored.
/// `section: None` models a missing/non-string field; `unknown_keys` models
/// extra config keys.
pub fn resolve_config(
    section: Option<&str>,
    unknown_keys: &[&str],
) -> Result<PlanModeConfig, PlanModeError> {
    let invalid = |message: String| {
        PlanModeError::new(
            PlanModeErrorCode::PlanStateUnavailable,
            message.clone(),
            "PlanModeConfig { section: non-empty string }",
            message,
            "fix the plan-mode deployment config",
        )
    };
    let Some(section) = section else {
        return Err(invalid("PlanModeConfig needs a string `section`".to_owned()));
    };
    if section.trim().is_empty() {
        return Err(invalid("PlanModeConfig needs a non-empty `section`".to_owned()));
    }
    if !unknown_keys.is_empty() {
        return Err(invalid(format!(
            "PlanModeConfig has unknown key(s) {} — config is {{ section }}",
            unknown_keys.join(", ")
        )));
    }
    Ok(PlanModeConfig {
        section: section.to_owned(),
    })
}

/// Wire value of the `plan` projection (`types.ts:21-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanProjection {
    pub active: bool,
    pub pending: bool,
}

/// A plan command awaiting its paired settlement (`types.ts:31`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningPlanCommand {
    pub command_id: String,
    pub wanted: bool,
}

/// Host fold state (`types.ts:27-36`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanUnitState {
    pub active: bool,
    pub wanted: Option<bool>,
    pub running: Option<RunningPlanCommand>,
    pub entered: bool,
}

/// Events the projection fold consumes (`index.ts:121-145`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanEvent {
    CommandRun {
        name: String,
        args: Option<String>,
        command_id: String,
    },
    CommandDone {
        command_id: String,
        success: bool,
    },
    PlanMode {
        active: bool,
    },
    Other,
}

impl PlanUnitState {
    pub fn new() -> Self {
        Self::default()
    }
    /// Fold one event (`index.ts:127-144`). Illegal/unpaired events are
    /// no-ops (fail-closed: state never moves without a paired success or a
    /// logged `plan/mode`).
    pub fn apply(&mut self, event: &PlanEvent) {
        match event {
            PlanEvent::CommandRun { name, args, command_id } if name == "plan" => {
                let Some(args) = args else { return };
                let wanted = args.trim() != "off";
                self.running = Some(RunningPlanCommand {
                    command_id: command_id.clone(),
                    wanted,
                });
            }
            PlanEvent::CommandDone { command_id, success } => {
                if self.running.as_ref().map(|r| &r.command_id) != Some(command_id) {
                    return;
                }
                let Some(running) = self.running.take() else { return };
                self.wanted = if *success && running.wanted != self.active {
                    Some(running.wanted)
                } else {
                    None
                };
            }
            PlanEvent::PlanMode { active } => {
                self.active = *active;
                self.wanted = None;
                self.entered = self.entered || *active;
            }
            _ => {}
        }
    }
    /// Cropped wire view (`index.ts:146-152`).
    pub fn view(&self) -> PlanProjection {
        let wanted = self.running.as_ref().map(|r| r.wanted).or(self.wanted);
        PlanProjection {
            active: self.active,
            pending: wanted.is_some_and(|w| w != self.active),
        }
    }
}

/// The plan's first markdown heading, any level (`index.ts:74-81`).
pub fn first_heading(plan: &str) -> Option<String> {
    for line in plan.lines() {
        let hashes = line.chars().take_while(|c| *c == '#').count();
        if (1..=6).contains(&hashes) {
            let rest = &line[hashes..];
            if rest.starts_with(char::is_whitespace) {
                let heading = rest.trim();
                if !heading.is_empty() {
                    return Some(heading.to_owned());
                }
            }
        }
    }
    None
}

/// Validate an exit-plan submission (`index.ts:324-326`): non-empty markdown
/// starting with a `#` heading. Returns the heading on success.
pub fn validate_exit_plan(plan: &str) -> Result<String, PlanModeError> {
    let trimmed = plan.trim();
    let ok = trimmed.starts_with('#')
        && trimmed[1..].starts_with(char::is_whitespace)
        && trimmed[1..].trim_start().chars().next().is_some();
    if !ok {
        return Err(PlanModeError::new(
            PlanModeErrorCode::PlanRevisionRequested,
            format!(
                "{EXIT_PLAN_MODE} requires a non-empty markdown plan starting with a # heading"
            ),
            "markdown plan starting with a # heading",
            "plan without a leading # heading",
            "start the plan with `# <name>`",
        ));
    }
    Ok(first_heading(plan).unwrap_or_else(|| "Plan".to_owned()))
}

/// One review answer item (`index.ts:372-380`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewAnswerItem {
    pub id: String,
    pub selected: Vec<String>,
    pub custom: Option<String>,
}

/// Classify a review answer (`index.ts:372-380`): exactly one `Approve`
/// selection with no custom text approves; anything else is a revision
/// request carrying the user's feedback.
pub fn classify_review(answers: &[ReviewAnswerItem]) -> Result<(), PlanModeError> {
    let items: Vec<&ReviewAnswerItem> = answers.iter().filter(|a| a.id == REVIEW_ID).collect();
    let item = if items.len() == 1 { Some(items[0]) } else { None };
    let approved = item.is_some_and(|i| {
        i.selected.len() == 1 && i.selected[0] == APPROVE_LABEL && i.custom.is_none()
    });
    if approved {
        return Ok(());
    }
    let feedback = item.and_then(|i| i.custom.clone()).unwrap_or_default();
    let message = if feedback.is_empty() {
        "The user chose to keep planning; revise the plan and present it again.".to_owned()
    } else {
        format!("The user chose to keep planning; their feedback: {feedback}")
    };
    Err(PlanModeError::new(
        PlanModeErrorCode::PlanRevisionRequested,
        message,
        "Approve selection",
        "keep-planning selection",
        "revise the plan from the feedback and present it again",
    ))
}

/// What `set` did (`index.ts:461`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    Committed,
    Queued,
    Cancelled,
    Noop,
}

/// Host effect the caller must durably apply (live append deferred).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanEffect {
    /// Append logged `plan/mode { active }` (Invariant #1).
    AppendMode { active: bool },
    /// Inject the user-switch narration notice.
    Narrate { active: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingIntent {
    active: bool,
    narrate: bool,
}

/// Pure selection state machine (`index.ts:159-514` controller logic minus
/// live seams). `ready = false` models the projection reader not yet
/// registered (`PLAN_STATE_UNAVAILABLE`, `index.ts:424-429`).
#[derive(Debug, Clone)]
pub struct PlanController {
    section: String,
    state: PlanUnitState,
    pending: Option<PendingIntent>,
    ready: bool,
}

impl PlanController {
    pub fn new(config: PlanModeConfig) -> Self {
        Self {
            section: config.section,
            state: PlanUnitState::new(),
            pending: None,
            ready: true,
        }
    }
    /// Controller whose projection reader is not registered yet.
    pub fn not_ready(config: PlanModeConfig) -> Self {
        Self {
            ready: false,
            ..Self::new(config)
        }
    }
    pub fn mark_ready(&mut self) {
        self.ready = true;
    }
    pub fn state(&self) -> &PlanUnitState {
        &self.state
    }
    /// Fold an external logged event into the projection state.
    pub fn apply_event(&mut self, event: &PlanEvent) {
        self.state.apply(event);
    }

    fn plan_state(&self) -> Result<&PlanUnitState, PlanModeError> {
        if !self.ready {
            return Err(PlanModeError::new(
                PlanModeErrorCode::PlanStateUnavailable,
                "plan mode is not ready; await plugin activation before running an agent",
                "registered plan projection reader",
                "projection reader not registered",
                "await plugin activation before running an agent",
            ));
        }
        Ok(&self.state)
    }
    pub fn logged_active(&self) -> Result<bool, PlanModeError> {
        Ok(self.plan_state()?.active)
    }
    /// Pending selection if present, else logged state (`index.ts:416-418`).
    pub fn selected_active(&self) -> Result<bool, PlanModeError> {
        Ok(self.pending.map(|p| p.active).unwrap_or(self.logged_active()?))
    }
    /// Whether the exit tool is offered (`index.ts:406-409`): selected or
    /// ever entered; a cancelled first entry withdraws it.
    pub fn exit_tool_offered(&self) -> Result<bool, PlanModeError> {
        Ok(self.selected_active()? || self.plan_state()?.entered)
    }
    /// Logged state plus pending selection (`index.ts:438-442`).
    pub fn get(&self) -> Result<(bool, Option<bool>), PlanModeError> {
        Ok((self.logged_active()?, self.pending.map(|p| p.active)))
    }

    /// Select plan mode on/off (`index.ts:461-483`). Between turns the change
    /// commits immediately; during an open turn it queues for the next
    /// accepted pre-step. Repeated selection is a no-op. On `Committed` the
    /// caller must apply the returned effects (append + narrate) durably;
    /// the fold state here already reflects the commit.
    pub fn set(
        &mut self,
        active: bool,
        has_open_turn: bool,
    ) -> Result<(SetOutcome, Vec<PlanEffect>), PlanModeError> {
        let logged = self.logged_active()?;
        let target = self.pending.map(|p| p.active).unwrap_or(logged);
        if active == target {
            return Ok((SetOutcome::Noop, Vec::new()));
        }
        if has_open_turn {
            self.pending = Some(PendingIntent { active, narrate: true });
            let outcome = if logged == active {
                SetOutcome::Cancelled
            } else {
                SetOutcome::Queued
            };
            return Ok((outcome, Vec::new()));
        }
        if active == logged {
            self.pending = None;
            return Ok((SetOutcome::Cancelled, Vec::new()));
        }
        self.state.apply(&PlanEvent::PlanMode { active });
        self.pending = None;
        Ok((
            SetOutcome::Committed,
            vec![
                PlanEffect::AppendMode { active },
                PlanEffect::Narrate { active },
            ],
        ))
    }

    /// Commit a pending transition at an accepted step boundary
    /// (`index.ts:486-500`). Returns effects; narration only for user
    /// selections (the exit tool's result already narrates).
    pub fn on_boundary(&mut self) -> Result<Vec<PlanEffect>, PlanModeError> {
        let Some(pending) = self.pending else {
            return Ok(Vec::new());
        };
        if pending.active == self.logged_active()? {
            self.pending = None;
            return Ok(Vec::new());
        }
        self.state.apply(&PlanEvent::PlanMode { active: pending.active });
        self.pending = None;
        let mut effects = vec![PlanEffect::AppendMode { active: pending.active }];
        if pending.narrate {
            effects.push(PlanEffect::Narrate { active: pending.active });
        }
        Ok(effects)
    }

    /// Queue the silent exit selection after approval (`index.ts:383-385`):
    /// guidance stays for the rest of the tool batch; commit at next boundary.
    pub fn queue_approved_exit(&mut self) {
        self.pending = Some(PendingIntent { active: false, narrate: false });
    }

    /// `plan:policy` section text (`index.ts:184-196`).
    pub fn policy_section(&self) -> Result<String, PlanModeError> {
        let state = self.plan_state()?;
        if state.entered || self.pending.is_some_and(|p| p.active) {
            Ok(format!(
                "The following instructions apply only while plan mode is active.\n\n{}",
                self.section
            ))
        } else {
            Ok(String::new())
        }
    }
    /// `plan:status` section text (`index.ts:197-210`).
    pub fn status_section(&self) -> Result<String, PlanModeError> {
        let state = self.plan_state()?;
        let active = self.pending.map(|p| p.active).unwrap_or(state.active);
        if !state.entered && !active {
            return Ok(String::new());
        }
        Ok(if active {
            "Plan mode is active. Follow the plan-mode instructions.".to_owned()
        } else {
            "Plan mode is inactive. The plan-mode instructions no longer apply.".to_owned()
        })
    }
}

/// Narration notice text (`index.ts:502-510`).
pub fn narration_text(active: bool) -> &'static str {
    if active {
        "The user switched this session to plan mode."
    } else {
        "The user switched this session back to the default mode."
    }
}

/// `/plan` command outcome (`index.ts:248-295`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanCommandOutcome {
    pub success: bool,
    pub text: String,
    /// Message/attachments to steer into the agent, when present.
    pub steer_message: Option<String>,
    pub effects: Vec<PlanEffect>,
}

/// Handle `/plan [off|message]` (`index.ts:248-295`) against the pure
/// controller. Attachments cannot accompany `/plan off`.
pub fn handle_plan_command(
    controller: &mut PlanController,
    raw_input: &str,
    attachment_count: usize,
    has_open_turn: bool,
) -> Result<PlanCommandOutcome, PlanModeError> {
    let message = raw_input.trim();
    if message == "off" && attachment_count > 0 {
        return Ok(PlanCommandOutcome {
            success: false,
            text: "Attachments cannot accompany /plan off.".to_owned(),
            steer_message: None,
            effects: Vec::new(),
        });
    }
    if message == "off" {
        let (outcome, effects) = controller.set(false, has_open_turn)?;
        let text = match outcome {
            SetOutcome::Committed => "Plan mode off.",
            SetOutcome::Queued => "Leaving plan mode (applies from the next step).",
            SetOutcome::Cancelled => "Plan mode entry cancelled.",
            SetOutcome::Noop => {
                if controller.logged_active()? {
                    "Leaving plan mode (applies from the next step)."
                } else {
                    "Plan mode is already inactive."
                }
            }
        };
        return Ok(PlanCommandOutcome {
            success: true,
            text: text.to_owned(),
            steer_message: None,
            effects,
        });
    }
    let (outcome, effects) = controller.set(true, has_open_turn)?;
    let steer_message = if !message.is_empty() || attachment_count > 0 {
        Some(message.to_owned())
    } else {
        None
    };
    Ok(PlanCommandOutcome {
        success: true,
        text: if outcome == SetOutcome::Committed {
            "Plan mode on. Use /plan off to leave.".to_owned()
        } else {
            "Entering plan mode (applies from the next step). Use /plan off to leave.".to_owned()
        },
        steer_message,
        effects,
    })
}

/// Reviewer seam for the exit tool (live user-questions channel deferred).
/// `Err(())` models a dismissed review (`ASK_CANCELLED`, `index.ts:356-366`):
/// not a failure — the turn concludes and plan mode remains active.
pub type PlanReviewer =
    Arc<dyn Fn(&str) -> Result<Vec<ReviewAnswerItem>, ()> + Send + Sync>;

/// Exit-tool context; `declared_caps = []` by default (Invariant #2).
#[derive(Clone)]
pub struct ExitPlanToolContext {
    pub controller: Arc<Mutex<PlanController>>,
    pub reviewer: Option<PlanReviewer>,
    pub has_agent: bool,
    /// Service reloaded during review (`index.ts:368-374`). Shared flag
    /// (batch13 B2): the host flips it while review runs and the tool
    /// closure observes the update, unlike a by-value bool copy.
    pub disposed: Arc<AtomicBool>,
    pub declared_caps: Vec<Cap>,
}
impl ExitPlanToolContext {
    pub fn new(controller: Arc<Mutex<PlanController>>, reviewer: PlanReviewer) -> Self {
        Self {
            controller,
            reviewer: Some(reviewer),
            has_agent: true,
            disposed: Arc::new(AtomicBool::new(false)),
            declared_caps: Vec::new(),
        }
    }
    /// Host hook: mark the service reloaded; visible to in-flight reviews.
    pub fn mark_disposed(&self) {
        self.disposed.store(true, Ordering::SeqCst);
    }
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

fn fail_plan(e: PlanModeError) -> ToolFailure {
    let code = e.code.as_str();
    ToolFailure::with_info(e.message.clone(), ToolErrorInfo::new("PlanModeError", code))
}
fn fail_tool(name: &str, code: &str, message: impl Into<String>) -> ToolFailure {
    ToolFailure::with_info(message, ToolErrorInfo::new(name, code))
}

/// `exit_plan_mode` tool (`index.ts:306-401`). Admission outlives plan mode,
/// so the committed state is checked on every call; illegal calls fail
/// closed (`PLAN_NOT_ACTIVE`).
pub fn exit_plan_mode_tool(ctx: ExitPlanToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    ToolDefinition::new(EXIT_PLAN_MODE, EXIT_DESCRIPTION, move |req: &ToolExecutionRequest| {
        if !ctx.has_agent {
            return Err(fail_tool(
                "ToolContextUnavailableError",
                "TOOL_CONTEXT_UNAVAILABLE",
                format!("{EXIT_PLAN_MODE} requires a calling agent"),
            ));
        }
        {
            let controller = ctx.controller.lock().map_err(|_| {
                fail_plan(PlanModeError::new(
                    PlanModeErrorCode::PlanStateUnavailable,
                    "plan controller lock poisoned",
                    "unpoisoned plan controller",
                    "poisoned lock",
                    "restart the session",
                ))
            })?;
            if !controller.logged_active().map_err(fail_plan)? {
                return Err(fail_plan(PlanModeError::new(
                    PlanModeErrorCode::PlanNotActive,
                    format!("{EXIT_PLAN_MODE} is only available in plan mode"),
                    "active plan mode",
                    "plan mode inactive",
                    "work without the exit tool",
                )));
            }
        }
        let plan = match &req.arguments {
            ToolInput::Map(map) => map.get("plan").map(String::as_str),
            ToolInput::Text(text) => Some(text.as_str()),
        }
        .ok_or_else(|| {
            fail_tool("ToolArgsError", "INVALID_ARGS", "plan is required")
        })?;
        validate_exit_plan(plan).map_err(|e| {
            fail_tool("ToolArgsError", "INVALID_ARGS", e.message.clone())
        })?;
        let Some(reviewer) = &ctx.reviewer else {
            return Err(fail_tool(
                "ToolContextUnavailableError",
                "TOOL_CONTEXT_UNAVAILABLE",
                "no user-questions channel is available to review the plan; ask the user to switch the session mode instead",
            ));
        };
        let answers = match reviewer(plan) {
            Ok(answers) => answers,
            // Dismissed review: conclude turn, plan mode remains active.
            Err(()) => {
                return Ok(ToolExecutionSuccess {
                    value: "{\"approved\":false}".to_owned(),
                    content: vec![
                        "The user dismissed the plan review to reply in their own words; plan mode remains active."
                            .to_owned(),
                    ],
                    concludes_turn: true,
                });
            }
        };
        if ctx.disposed.load(Ordering::SeqCst) {
            return Err(fail_plan(PlanModeError::new(
                PlanModeErrorCode::PlanReviewInterrupted,
                "the plan-mode service was reloaded while the plan was under review; present the plan again",
                "live plan-mode service",
                "service reloaded during review",
                "present the plan again",
            )));
        }
        classify_review(&answers).map_err(fail_plan)?;
        let mut controller = ctx.controller.lock().map_err(|_| {
            fail_plan(PlanModeError::new(
                PlanModeErrorCode::PlanStateUnavailable,
                "plan controller lock poisoned",
                "unpoisoned plan controller",
                "poisoned lock",
                "restart the session",
            ))
        })?;
        // B2: revalidate invariants after the unlocked review callback.
        if !controller.logged_active().map_err(fail_plan)? {
            return Err(fail_plan(PlanModeError::new(
                PlanModeErrorCode::PlanNotActive,
                format!("{EXIT_PLAN_MODE} is only available in plan mode"),
                "active plan mode",
                "plan mode exited during review",
                "work without the exit tool",
            )));
        }
        controller.queue_approved_exit();
        Ok(ToolExecutionSuccess {
            value: "{\"approved\":true}".to_owned(),
            content: vec![
                "Plan approved — plan mode exited; carry out the plan starting with your next step."
                    .to_owned(),
            ],
            concludes_turn: false,
        })
    })
    .with_declared_caps(caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn controller() -> PlanController {
        PlanController::new(resolve_config(Some("Plan carefully."), &[]).unwrap())
    }

    #[test]
    fn resolve_config_fails_loud_on_missing_blank_unknown() {
        assert!(resolve_config(None, &[]).is_err());
        assert!(resolve_config(Some("  "), &[]).is_err());
        let err = resolve_config(Some("x"), &["bogus"]).unwrap_err();
        assert!(err.message.contains("unknown key(s) bogus"), "{}", err.message);
        assert_eq!(resolve_config(Some(" x "), &[]).unwrap().section, " x ");
    }

    #[test]
    fn projection_fold_command_lifecycle_and_pending_view() {
        let mut state = PlanUnitState::new();
        assert_eq!(state.view(), PlanProjection { active: false, pending: false });
        // /plan run (args present) -> running, pending in view.
        state.apply(&PlanEvent::CommandRun {
            name: "plan".to_owned(),
            args: Some("".to_owned()),
            command_id: "c1".to_owned(),
        });
        assert_eq!(state.view(), PlanProjection { active: false, pending: true });
        // Unpaired done is a no-op.
        state.apply(&PlanEvent::CommandDone { command_id: "nope".to_owned(), success: true });
        assert!(state.running.is_some());
        // Paired success -> wanted recorded, still pending until plan/mode.
        state.apply(&PlanEvent::CommandDone { command_id: "c1".to_owned(), success: true });
        assert_eq!(state.wanted, Some(true));
        assert!(state.view().pending);
        state.apply(&PlanEvent::PlanMode { active: true });
        assert_eq!(state.view(), PlanProjection { active: true, pending: false });
        assert!(state.entered);
        // Failed command clears wanted.
        state.apply(&PlanEvent::CommandRun {
            name: "plan".to_owned(),
            args: Some("off".to_owned()),
            command_id: "c2".to_owned(),
        });
        state.apply(&PlanEvent::CommandDone { command_id: "c2".to_owned(), success: false });
        assert_eq!(state.wanted, None);
        assert!(state.active);
        // Args absent -> no-op; other commands ignored.
        state.apply(&PlanEvent::CommandRun {
            name: "plan".to_owned(),
            args: None,
            command_id: "c3".to_owned(),
        });
        assert!(state.running.is_none());
    }

    #[test]
    fn set_commit_queue_cancel_noop_and_boundary() {
        let mut c = controller();
        assert_eq!(c.get().unwrap(), (false, None));
        assert!(!c.exit_tool_offered().unwrap());
        // Between turns: commit immediately with append+narrate effects.
        let (outcome, effects) = c.set(true, false).unwrap();
        assert_eq!(outcome, SetOutcome::Committed);
        assert_eq!(
            effects,
            vec![PlanEffect::AppendMode { active: true }, PlanEffect::Narrate { active: true }]
        );
        assert!(c.logged_active().unwrap());
        assert!(c.exit_tool_offered().unwrap());
        // Repeat selection: noop.
        assert_eq!(c.set(true, false).unwrap().0, SetOutcome::Noop);
        // During open turn: queue, commit at boundary with narration.
        assert_eq!(c.set(false, true).unwrap().0, SetOutcome::Queued);
        assert_eq!(c.get().unwrap(), (true, Some(false)));
        assert!(c.logged_active().unwrap(), "not committed until boundary");
        let effects = c.on_boundary().unwrap();
        assert_eq!(
            effects,
            vec![PlanEffect::AppendMode { active: false }, PlanEffect::Narrate { active: false }]
        );
        assert!(!c.logged_active().unwrap());
        // Exit tool stays offered after leaving (entered).
        assert!(c.exit_tool_offered().unwrap());
        // Queue entry then cancel it during the same open turn.
        assert_eq!(c.set(true, true).unwrap().0, SetOutcome::Queued);
        assert_eq!(c.set(false, true).unwrap().0, SetOutcome::Cancelled);
        assert_eq!(c.on_boundary().unwrap(), Vec::new());
        assert!(!c.logged_active().unwrap());
    }

    #[test]
    fn not_ready_fails_closed_with_state_unavailable() {
        let mut c = PlanController::not_ready(resolve_config(Some("s"), &[]).unwrap());
        assert_eq!(
            c.logged_active().unwrap_err().code,
            PlanModeErrorCode::PlanStateUnavailable
        );
        assert!(c.set(true, false).is_err());
        c.mark_ready();
        assert!(c.set(true, false).is_ok());
    }

    #[test]
    fn sections_and_narration() {
        let mut c = controller();
        assert_eq!(c.policy_section().unwrap(), "");
        assert_eq!(c.status_section().unwrap(), "");
        c.set(true, true).unwrap(); // queued entry: policy shows, status active
        assert!(c.policy_section().unwrap().contains("Plan carefully."));
        assert!(c.status_section().unwrap().contains("Plan mode is active"));
        c.on_boundary().unwrap();
        c.set(false, false).unwrap();
        assert!(c.status_section().unwrap().contains("Plan mode is inactive"));
        assert_eq!(narration_text(true), "The user switched this session to plan mode.");
        assert_eq!(
            narration_text(false),
            "The user switched this session back to the default mode."
        );
    }

    #[test]
    fn plan_command_messages() {
        let mut c = controller();
        let out = handle_plan_command(&mut c, "off", 1, false).unwrap();
        assert!(!out.success);
        assert_eq!(out.text, "Attachments cannot accompany /plan off.");
        let out = handle_plan_command(&mut c, "off", 0, false).unwrap();
        assert_eq!(out.text, "Plan mode is already inactive.");
        let out = handle_plan_command(&mut c, "refactor auth", 0, false).unwrap();
        assert_eq!(out.text, "Plan mode on. Use /plan off to leave.");
        assert_eq!(out.steer_message.as_deref(), Some("refactor auth"));
        let out = handle_plan_command(&mut c, "off", 0, true).unwrap();
        assert_eq!(out.text, "Leaving plan mode (applies from the next step).");
        // Repeat /plan off while exit queued keeps queued wording (noop path).
        let out = handle_plan_command(&mut c, "off", 0, true).unwrap();
        assert_eq!(out.text, "Leaving plan mode (applies from the next step).");
        c.on_boundary().unwrap();
        assert!(!c.logged_active().unwrap());
    }

    #[test]
    fn heading_and_review_classification() {
        assert_eq!(first_heading("intro\n## Deep plan  \nbody").as_deref(), Some("Deep plan"));
        assert_eq!(first_heading("no heading"), None);
        assert!(validate_exit_plan("# Plan\nsteps").is_ok());
        assert!(validate_exit_plan("Plan\nsteps").is_err());
        assert!(validate_exit_plan("#").is_err());
        assert!(validate_exit_plan("## Sub only").is_err(), "must start with # heading");

        let approve = vec![ReviewAnswerItem {
            id: REVIEW_ID.to_owned(),
            selected: vec![APPROVE_LABEL.to_owned()],
            custom: None,
        }];
        assert!(classify_review(&approve).is_ok());
        let keep = vec![ReviewAnswerItem {
            id: REVIEW_ID.to_owned(),
            selected: vec![KEEP_PLANNING_LABEL.to_owned()],
            custom: Some("add tests".to_owned()),
        }];
        let err = classify_review(&keep).unwrap_err();
        assert_eq!(err.code, PlanModeErrorCode::PlanRevisionRequested);
        assert!(err.message.contains("their feedback: add tests"));
        assert!(classify_review(&[]).is_err());
    }

    #[test]
    fn exit_tool_dispatch_approve_dismiss_and_not_active() {
        use harness_caps::{CapabilityGate, Grant};
        use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
        use harness_types::ToolCallId;

        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);
        let run = |ctx: ExitPlanToolContext, id: &str, plan: &str| {
            let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
            let tool = exit_plan_mode_tool(ctx);
            assert!(tool.declared_caps().is_empty());
            let _d = svc.register(tool).unwrap();
            svc.dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new(id).unwrap(),
                    EXIT_PLAN_MODE,
                    ToolInput::map([("plan", plan)]),
                ),
                &gate,
            )
            .unwrap()
        };

        // Not in plan mode: fail-closed PLAN_NOT_ACTIVE.
        let shared = Arc::new(Mutex::new(controller()));
        let approve: PlanReviewer = Arc::new(|_| {
            Ok(vec![ReviewAnswerItem {
                id: REVIEW_ID.to_owned(),
                selected: vec![APPROVE_LABEL.to_owned()],
                custom: None,
            }])
        });
        let out = run(
            ExitPlanToolContext::new(Arc::clone(&shared), Arc::clone(&approve)),
            "p1",
            "# Plan\nsteps",
        );
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "PLAN_NOT_ACTIVE"
        );

        // Enter plan mode, approve: silent exit queued, commits at boundary.
        shared.lock().unwrap().set(true, false).unwrap();
        let out = run(
            ExitPlanToolContext::new(Arc::clone(&shared), Arc::clone(&approve)),
            "p2",
            "# Plan\nsteps",
        );
        assert!(out.is_success(), "{:?}", out.content());
        assert!(out.content()[0].contains("Plan approved"));
        {
            let mut c = shared.lock().unwrap();
            assert!(c.logged_active().unwrap(), "still active until boundary");
            let effects = c.on_boundary().unwrap();
            assert_eq!(effects, vec![PlanEffect::AppendMode { active: false }], "no narration");
            assert!(!c.logged_active().unwrap());
        }

        // Dismissed review: success with concludes_turn, stays in plan mode.
        shared.lock().unwrap().set(true, false).unwrap();
        let dismiss: PlanReviewer = Arc::new(|_| Err(()));
        let out = run(
            ExitPlanToolContext::new(Arc::clone(&shared), dismiss),
            "p3",
            "# Plan\nsteps",
        );
        assert!(out.is_success());
        assert!(out.as_success().unwrap().concludes_turn);
        assert!(shared.lock().unwrap().logged_active().unwrap());

        // Keep planning: structured PLAN_REVISION_REQUESTED.
        let keep: PlanReviewer = Arc::new(|_| {
            Ok(vec![ReviewAnswerItem {
                id: REVIEW_ID.to_owned(),
                selected: vec![KEEP_PLANNING_LABEL.to_owned()],
                custom: None,
            }])
        });
        let out = run(ExitPlanToolContext::new(Arc::clone(&shared), keep), "p4", "# Plan\nsteps");
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "PLAN_REVISION_REQUESTED"
        );
        // Bad plan shape rejected before review.
        let out = run(
            ExitPlanToolContext::new(Arc::clone(&shared), approve),
            "p5",
            "no heading",
        );
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "INVALID_ARGS"
        );
    }

    #[test]
    fn exit_tool_disposed_and_inactive_during_review_fail_closed() {
        use harness_caps::{CapabilityGate, Grant};
        use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
        use harness_types::ToolCallId;
        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);
        let run = |ctx: ExitPlanToolContext, id: &str| {
            let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
            let _d = svc.register(exit_plan_mode_tool(ctx)).unwrap();
            svc.dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new(id).unwrap(),
                    EXIT_PLAN_MODE,
                    ToolInput::map([("plan", "# Plan\nsteps")]),
                ),
                &gate,
            )
            .unwrap()
        };
        let approve = || {
            vec![ReviewAnswerItem {
                id: REVIEW_ID.to_owned(),
                selected: vec![APPROVE_LABEL.to_owned()],
                custom: None,
            }]
        };
        // B2a: disposed flipped *during* review is observed via shared flag.
        let shared = Arc::new(Mutex::new(controller()));
        shared.lock().unwrap().set(true, false).unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let flag2 = Arc::clone(&flag);
        let reviewer: PlanReviewer = Arc::new(move |_| {
            flag2.store(true, Ordering::SeqCst);
            Ok(approve())
        });
        let mut ctx = ExitPlanToolContext::new(Arc::clone(&shared), reviewer);
        ctx.disposed = Arc::clone(&flag);
        let out = run(ctx, "d1");
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "PLAN_REVIEW_INTERRUPTED"
        );
        assert!(shared.lock().unwrap().logged_active().unwrap(), "no exit queued");
        // B2b: plan mode exited during review -> relock revalidation rejects.
        let shared2 = Arc::clone(&shared);
        let reviewer2: PlanReviewer = Arc::new(move |_| {
            shared2.lock().unwrap().set(false, false).unwrap();
            Ok(approve())
        });
        let out = run(ExitPlanToolContext::new(Arc::clone(&shared), reviewer2), "d2");
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "PLAN_NOT_ACTIVE"
        );
    }
}
