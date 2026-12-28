//! `harness-goal` — pure-std goal domain/fold logic and `tool-goal` validation/rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/goal/goal/src/types.ts:1-149`
//!   - `upstream/dsh/packages/goal/goal/src/domain.ts:1-117`
//!   - `upstream/dsh/packages/goal/goal/src/fold.ts:1-366`
//!   - `upstream/dsh/packages/goal/tool-goal/src/index.ts:1-339`
//!   - `upstream/dsh/packages/goal/tool-goal/src/authority.ts`, `projection.ts`, `wrapup.ts`
//! - **Blood discipline** (`blood 0.0.23`): AGENTS.md §4 invariants #1 (append-only change
//!   log, replay projection), #2 (`declared_caps = []` default), #4 (consuming transaction);
//!   `upstream/blood-guide/ownership.txt:42-48`, `effects.txt:5-23`.
//! - **Deferred**: goal-round-driver/command-goal live wiring, session persistence.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
use harness_core::tools::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};

/// Structured goal error (AGENTS.md §6; codes from `goal/src/domain.ts:104-114`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalError {
    pub code: GoalErrorCode,
    pub expected: String,
    pub found: String,
    pub location: &'static str,
    pub fix_hint: &'static str,
}
impl GoalError {
    fn new(code: GoalErrorCode, expected: impl Into<String>, found: impl Into<String>, location: &'static str, fix_hint: &'static str) -> Self {
        Self { code, expected: expected.into(), found: found.into(), location, fix_hint }
    }
}
impl std::fmt::Display for GoalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: expected {}, found {} at {} ({})", self.code.as_str(), self.expected, self.found, self.location, self.fix_hint)
    }
}
impl std::error::Error for GoalError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalErrorCode {
    AgentNotLive, NotFound, AlreadyExists, StaleRevision, InvalidObjective,
    InvalidMaxRounds, InvalidBlockReason, InvalidEdit, InvalidTransition, StateCorrupt,
}
impl GoalErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentNotLive => "GOAL_AGENT_NOT_LIVE",
            Self::NotFound => "GOAL_NOT_FOUND",
            Self::AlreadyExists => "GOAL_ALREADY_EXISTS",
            Self::StaleRevision => "GOAL_STALE_REVISION",
            Self::InvalidObjective => "GOAL_INVALID_OBJECTIVE",
            Self::InvalidMaxRounds => "GOAL_INVALID_MAX_ROUNDS",
            Self::InvalidBlockReason => "GOAL_INVALID_BLOCK_REASON",
            Self::InvalidEdit => "GOAL_INVALID_EDIT",
            Self::InvalidTransition => "GOAL_INVALID_TRANSITION",
            Self::StateCorrupt => "GOAL_STATE_CORRUPT",
        }
    }
}

const LOC: &str = "harness-goal (upstream: packages/goal/goal/src/fold.ts)";

fn err(code: GoalErrorCode, expected: &str, found: impl Into<String>, hint: &'static str) -> GoalError {
    GoalError::new(code, expected, found, LOC, hint)
}

/// Durable phase (`goal/src/types.ts:42-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalPhase { Active, Paused, Blocked, Complete }
impl GoalPhase {
    pub fn as_str(self) -> &'static str {
        match self { Self::Active => "active", Self::Paused => "paused", Self::Blocked => "blocked", Self::Complete => "complete" }
    }
}

/// Process-local activation (`goal/src/types.ts:63-64`); never persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalActivation { Armed, Disarmed }
impl GoalActivation {
    pub fn as_str(self) -> &'static str { match self { Self::Armed => "armed", Self::Disarmed => "disarmed" } }
}

/// Block explanation (`goal/src/types.ts:49-54`); code is lower-kebab-case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalBlockReason { pub code: String, pub message: String }
impl GoalBlockReason {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Result<Self, GoalError> {
        let code = code.into();
        let message = message.into();
        let kebab = !code.is_empty()
            && code.split('-').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
            && code.chars().next().is_some_and(|c| c.is_ascii_lowercase());
        if !kebab || message.trim().is_empty() || message != message.trim() {
            return Err(err(GoalErrorCode::InvalidBlockReason, "lower-kebab code + normalized non-empty message", format!("code={code:?}"), "supply a lower-kebab-case code and trimmed message"));
        }
        Ok(Self { code, message })
    }
}

/// CAS identity (`goal/src/types.ts:18-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalRef { pub id: String, pub revision: u64 }

/// Full durable snapshot (`goal/src/types.ts:57-68`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalSnapshot {
    pub id: String,
    pub revision: u64,
    pub objective: String,
    pub phase: GoalPhase,
    pub blocked_reason: Option<GoalBlockReason>,
    pub max_goal_rounds: u64,
}
impl GoalSnapshot {
    pub fn goal_ref(&self) -> GoalRef { GoalRef { id: self.id.clone(), revision: self.revision } }
    fn validate(&self) -> Result<(), GoalError> {
        if self.id.is_empty() || self.revision == 0 {
            return Err(err(GoalErrorCode::StateCorrupt, "non-empty id + positive revision", format!("id={:?} revision={}", self.id, self.revision), "inspect the goal change log"));
        }
        validate_objective(&self.objective)?;
        if self.max_goal_rounds == 0 {
            return Err(err(GoalErrorCode::InvalidMaxRounds, "positive max_goal_rounds", "0", "supply a positive round cap"));
        }
        if (self.phase == GoalPhase::Blocked) != self.blocked_reason.is_some() {
            return Err(err(GoalErrorCode::InvalidBlockReason, "blocked_reason present exactly while blocked", self.phase.as_str(), "align phase and blocked_reason"));
        }
        Ok(())
    }
}

fn validate_objective(objective: &str) -> Result<(), GoalError> {
    if objective.trim().is_empty() || objective != objective.trim() {
        return Err(err(GoalErrorCode::InvalidObjective, "normalized non-empty objective", format!("{objective:?}"), "trim the objective"));
    }
    Ok(())
}

/// Operation verbs (`goal/src/domain.ts:14-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalOperation { Create, Edit, Pause, Resume, Complete, Block, Clear }

/// Durable change (`goal/src/domain.ts:24-44`), version 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalChange {
    Snapshot { operation: GoalOperation, goal: GoalSnapshot, rounds_started: u64, created_at: u64, updated_at: u64 },
    Clear { cleared: GoalRef, cleared_at: u64 },
}
impl GoalChange {
    pub fn goal_ref(&self) -> GoalRef {
        match self {
            Self::Snapshot { goal, .. } => goal.goal_ref(),
            Self::Clear { cleared, .. } => cleared.clone(),
        }
    }
}

/// Admitted-round attribution (`goal/src/domain.ts:47-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GoalMessageSource { pub goal_id: String, pub revision: u64, pub round: u64 }

/// Fold accumulator (`goal/src/fold.ts:30-51`).
#[derive(Debug, Clone, Default)]
pub struct GoalFoldState {
    pub goal: Option<GoalSnapshot>,
    pub rounds_started: u64,
    pub created_at: Option<u64>,
    pub updated_at: Option<u64>,
    pub last_ref: Option<GoalRef>,
    pub seen_goal_ids: BTreeSet<String>,
}

fn require_next_revision(current: &GoalSnapshot, next: &GoalRef) -> Result<(), GoalError> {
    if next.id != current.id || current.revision.checked_add(1) != Some(next.revision) {
        return Err(err(GoalErrorCode::StaleRevision, "next revision of current goal", format!("{}@{}", next.id, next.revision), "re-read the goal and retry with its exact ref"));
    }
    Ok(())
}

fn require_same_definition(current: &GoalSnapshot, next: &GoalSnapshot) -> Result<(), GoalError> {
    if next.objective != current.objective || next.max_goal_rounds != current.max_goal_rounds {
        return Err(err(GoalErrorCode::InvalidTransition, "unchanged objective/max_goal_rounds", "definition changed", "use edit to change the definition"));
    }
    Ok(())
}

/// Validate and apply one change (`goal/src/fold.ts:276-330`).
pub fn apply_goal_change(state: &mut GoalFoldState, change: &GoalChange) -> Result<(), GoalError> {
    match change {
        GoalChange::Clear { cleared, cleared_at } => {
            let current = state.goal.as_ref().ok_or_else(|| err(GoalErrorCode::NotFound, "current goal", "none", "create a goal first"))?;
            require_next_revision(current, cleared)?;
            if *cleared_at < state.updated_at.unwrap_or(0) {
                return Err(err(GoalErrorCode::StateCorrupt, "cleared_at >= updated_at", cleared_at.to_string(), "inspect the goal change log"));
            }
            state.goal = None;
            state.rounds_started = 0;
            state.created_at = None;
            state.updated_at = None;
            state.last_ref = Some(cleared.clone());
            Ok(())
        }
        GoalChange::Snapshot { operation, goal, rounds_started, created_at, updated_at } => {
            goal.validate()?;
            if updated_at < created_at {
                return Err(err(GoalErrorCode::StateCorrupt, "updated_at >= created_at", format!("{created_at}>{updated_at}"), "inspect the goal change log"));
            }
            match operation {
                GoalOperation::Create => {
                    let current_open = state.goal.as_ref().is_some_and(|g| g.phase != GoalPhase::Complete);
                    if goal.revision != 1 || goal.phase != GoalPhase::Active || *rounds_started != 0
                        || current_open || state.seen_goal_ids.contains(&goal.id) {
                        return Err(err(GoalErrorCode::AlreadyExists, "fresh active revision-one goal, zero rounds, unseen id", format!("{}@{} {}", goal.id, goal.revision, goal.phase.as_str()), "clear/complete the current goal and use a fresh id"));
                    }
                    state.seen_goal_ids.insert(goal.id.clone());
                }
                // A1 (batch12 Advisory): a Snapshot carrying Clear is corrupt log
                // data, not a programmer invariant — fail closed, never panic.
                GoalOperation::Clear => {
                    return Err(err(
                        GoalErrorCode::StateCorrupt,
                        "clear via GoalChange::Clear tombstone variant",
                        "GoalChange::Snapshot with operation=Clear",
                        "append a GoalChange::Clear tombstone instead of a Snapshot",
                    ));
                }
                op => {
                    let current = state.goal.clone().ok_or_else(|| err(GoalErrorCode::NotFound, "current goal", "none", "create a goal first"))?;
                    require_next_revision(&current, &goal.goal_ref())?;
                    if Some(*created_at) != state.created_at
                        || *updated_at < state.updated_at.unwrap_or(0)
                        || *rounds_started != state.rounds_started {
                        return Err(err(GoalErrorCode::StateCorrupt, "preserved counters/timestamps", "counters drifted", "inspect the goal change log"));
                    }
                    let invalid = |what: &str| err(GoalErrorCode::InvalidTransition, what, format!("{:?} {}->{}", op, current.phase.as_str(), goal.phase.as_str()), "follow the goal phase state machine");
                    match op {
                        GoalOperation::Edit => {
                            if goal.phase != current.phase || goal.blocked_reason != current.blocked_reason {
                                return Err(invalid("edit keeps phase/blocked_reason"));
                            }
                        }
                        GoalOperation::Pause => {
                            require_same_definition(&current, goal)?;
                            if current.phase != GoalPhase::Active || goal.phase != GoalPhase::Paused { return Err(invalid("active->paused")); }
                        }
                        GoalOperation::Resume => {
                            require_same_definition(&current, goal)?;
                            let resumable = matches!(current.phase, GoalPhase::Active | GoalPhase::Paused | GoalPhase::Blocked);
                            if !resumable || goal.phase != GoalPhase::Active || state.rounds_started >= goal.max_goal_rounds {
                                return Err(invalid("resumable phase -> active within round budget"));
                            }
                        }
                        GoalOperation::Complete => {
                            require_same_definition(&current, goal)?;
                            if current.phase == GoalPhase::Complete || goal.phase != GoalPhase::Complete { return Err(invalid("open->complete")); }
                        }
                        GoalOperation::Block => {
                            require_same_definition(&current, goal)?;
                            if current.phase != GoalPhase::Active || goal.phase != GoalPhase::Blocked { return Err(invalid("active->blocked")); }
                        }
                        GoalOperation::Create | GoalOperation::Clear => {
                            return Err(invalid("non-create/clear operation in snapshot transition"));
                        }
                    }
                }
            }
            state.goal = Some(goal.clone());
            state.rounds_started = *rounds_started;
            state.created_at = Some(*created_at);
            state.updated_at = Some(*updated_at);
            state.last_ref = Some(goal.goal_ref());
            Ok(())
        }
    }
}

/// Apply one admitted round (`goal/src/fold.ts:338-352`).
pub fn apply_goal_round(state: &mut GoalFoldState, source: &GoalMessageSource) -> Result<(), GoalError> {
    let current = state.goal.as_ref().ok_or_else(|| err(GoalErrorCode::NotFound, "active current goal", "none", "create a goal first"))?;
    if current.phase != GoalPhase::Active || source.goal_id != current.id
        || source.revision != current.revision
        || state.rounds_started.checked_add(1) != Some(source.round)
        || source.round > current.max_goal_rounds {
        return Err(err(GoalErrorCode::InvalidTransition, "next admitted round of the active goal", format!("round {}", source.round), "admit rounds sequentially within the cap"));
    }
    state.rounds_started = source.round;
    Ok(())
}

/// Replay a change log from scratch (invariant #1).
pub fn fold_goal(changes: &[GoalChange]) -> Result<GoalFoldState, GoalError> {
    let mut state = GoalFoldState::default();
    for change in changes { apply_goal_change(&mut state, change)?; }
    Ok(state)
}

/// In-memory goal store: append-only log + incremental fold (own-design host seam).
#[derive(Debug, Default)]
pub struct GoalStore {
    log: Vec<GoalChange>,
    state: GoalFoldState,
    activation: Option<GoalActivation>,
    next_id: u64,
}
impl GoalStore {
    pub fn new() -> Self { Self::default() }
    pub fn state(&self) -> &GoalFoldState { &self.state }
    pub fn log(&self) -> &[GoalChange] { &self.log }
    pub fn activation(&self) -> GoalActivation {
        match (&self.state.goal, self.activation) {
            (Some(g), Some(a)) if g.phase == GoalPhase::Active => a,
            _ => GoalActivation::Disarmed,
        }
    }
    fn commit(&mut self, change: GoalChange) -> Result<GoalRef, GoalError> {
        let mut next = self.state.clone();
        apply_goal_change(&mut next, &change)?;
        let r = change.goal_ref();
        self.log.push(change);
        self.state = next;
        Ok(r)
    }
    /// Create (`goal/src/types.ts:26-34`); `now_ms` is injected (invariant #3).
    pub fn create(&mut self, objective: &str, max_goal_rounds: u64, now_ms: u64) -> Result<GoalRef, GoalError> {
        validate_objective(objective)?;
        if max_goal_rounds == 0 {
            return Err(err(GoalErrorCode::InvalidMaxRounds, "positive max_goal_rounds", "0", "supply a positive round cap"));
        }
        self.next_id = self.next_id.checked_add(1).ok_or_else(|| err(GoalErrorCode::StateCorrupt, "goal id space", "exhausted", "start a new session"))?;
        let goal = GoalSnapshot {
            id: format!("goal-{}", self.next_id), revision: 1, objective: objective.to_owned(),
            phase: GoalPhase::Active, blocked_reason: None, max_goal_rounds,
        };
        let r = self.commit(GoalChange::Snapshot {
            operation: GoalOperation::Create, goal, rounds_started: 0, created_at: now_ms, updated_at: now_ms,
        })?;
        self.activation = Some(GoalActivation::Armed);
        Ok(r)
    }
    fn current(&self, expected: &GoalRef) -> Result<GoalSnapshot, GoalError> {
        let current = self.state.goal.clone().ok_or_else(|| err(GoalErrorCode::NotFound, "current goal", "none", "create a goal first"))?;
        if current.goal_ref() != *expected {
            return Err(err(GoalErrorCode::StaleRevision, "exact current ref", format!("{}@{}", expected.id, expected.revision), "re-read with get_goal"));
        }
        Ok(current)
    }
    fn mutate(&mut self, expected: &GoalRef, operation: GoalOperation, now_ms: u64, f: impl FnOnce(&mut GoalSnapshot)) -> Result<GoalRef, GoalError> {
        let mut goal = self.current(expected)?;
        goal.revision = goal.revision.checked_add(1).ok_or_else(|| err(GoalErrorCode::StateCorrupt, "revision space", "exhausted", "clear and recreate"))?;
        f(&mut goal);
        if goal.phase != GoalPhase::Blocked { goal.blocked_reason = None; }
        self.commit(GoalChange::Snapshot {
            operation, goal, rounds_started: self.state.rounds_started,
            created_at: self.state.created_at.unwrap_or(now_ms), updated_at: now_ms,
        })
    }
    pub fn edit(&mut self, expected: &GoalRef, objective: Option<&str>, max_goal_rounds: Option<u64>, now_ms: u64) -> Result<GoalRef, GoalError> {
        if objective.is_none() && max_goal_rounds.is_none() {
            return Err(err(GoalErrorCode::InvalidEdit, "at least one edited field", "none", "supply objective and/or max_goal_rounds"));
        }
        if let Some(o) = objective { validate_objective(o)?; }
        if max_goal_rounds == Some(0) {
            return Err(err(GoalErrorCode::InvalidMaxRounds, "positive max_goal_rounds", "0", "supply a positive round cap"));
        }
        self.mutate(expected, GoalOperation::Edit, now_ms, |g| {
            if let Some(o) = objective { g.objective = o.to_owned(); }
            if let Some(m) = max_goal_rounds { g.max_goal_rounds = m; }
        })
    }
    pub fn pause(&mut self, expected: &GoalRef, now_ms: u64) -> Result<GoalRef, GoalError> {
        let r = self.mutate(expected, GoalOperation::Pause, now_ms, |g| g.phase = GoalPhase::Paused)?;
        self.activation = Some(GoalActivation::Disarmed);
        Ok(r)
    }
    pub fn resume(&mut self, expected: &GoalRef, now_ms: u64) -> Result<GoalRef, GoalError> {
        let r = self.mutate(expected, GoalOperation::Resume, now_ms, |g| g.phase = GoalPhase::Active)?;
        self.activation = Some(GoalActivation::Armed);
        Ok(r)
    }
    pub fn complete(&mut self, expected: &GoalRef, now_ms: u64) -> Result<GoalRef, GoalError> {
        let r = self.mutate(expected, GoalOperation::Complete, now_ms, |g| g.phase = GoalPhase::Complete)?;
        self.activation = Some(GoalActivation::Disarmed);
        Ok(r)
    }
    pub fn block(&mut self, expected: &GoalRef, reason: GoalBlockReason, now_ms: u64) -> Result<GoalRef, GoalError> {
        let r = self.mutate(expected, GoalOperation::Block, now_ms, |g| {
            g.phase = GoalPhase::Blocked;
            g.blocked_reason = Some(reason);
        })?;
        self.activation = Some(GoalActivation::Disarmed);
        Ok(r)
    }
    pub fn clear(&mut self, expected: &GoalRef, now_ms: u64) -> Result<GoalRef, GoalError> {
        let current = self.current(expected)?;
        let cleared = GoalRef { id: current.id, revision: current.revision.checked_add(1).ok_or_else(|| err(GoalErrorCode::StateCorrupt, "revision space", "exhausted", "start a new session"))? };
        let r = self.commit(GoalChange::Clear { cleared, cleared_at: now_ms })?;
        self.activation = None;
        Ok(r)
    }
    /// Render the current projection (`tool-goal/src/projection.ts`).
    ///
    /// A2 (batch12 Advisory): strings go through RFC 8259 [`json_escape`]
    /// (Rust `{:?}` emits `\u{..}` escapes that are not valid JSON), and a
    /// blocked goal surfaces its `blockedReason` (`{code, message}`, else
    /// `null`) so model/UI consumers see why it is blocked.
    pub fn render(&self) -> String {
        match &self.state.goal {
            None => "{\"goal\":null}".to_owned(),
            Some(g) => {
                let blocked = match &g.blocked_reason {
                    Some(r) => format!(
                        "{{\"code\":{},\"message\":{}}}",
                        json_escape(&r.code),
                        json_escape(&r.message)
                    ),
                    None => "null".to_owned(),
                };
                format!(
                    "{{\"goal\":{{\"id\":{},\"revision\":{},\"objective\":{},\"phase\":{},\"blockedReason\":{},\"roundsStarted\":{},\"maxGoalRounds\":{}}},\"activation\":{}}}",
                    json_escape(&g.id),
                    g.revision,
                    json_escape(&g.objective),
                    json_escape(g.phase.as_str()),
                    blocked,
                    self.state.rounds_started,
                    g.max_goal_rounds,
                    json_escape(self.activation().as_str())
                )
            }
        }
    }
}

/// RFC 8259 JSON string escaping (quoted): `\"`, `\\`, `\b`, `\f`, `\n`,
/// `\r`, `\t`, and `\u00XX` for other C0 controls. Non-ASCII passes through
/// unescaped, matching `JSON.stringify`.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Tool context; `declared_caps = []` by default (invariant #2).
#[derive(Clone)]
pub struct GoalToolContext {
    pub store: Arc<Mutex<GoalStore>>,
    pub declared_caps: Vec<Cap>,
    pub default_max_rounds: u64,
    pub now_ms: Arc<dyn Fn() -> u64 + Send + Sync>,
}
impl GoalToolContext {
    pub fn new(now_ms: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self { store: Arc::new(Mutex::new(GoalStore::new())), declared_caps: Vec::new(), default_max_rounds: 20, now_ms: Arc::new(now_ms) }
    }
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

fn arg<'a>(req: &'a ToolExecutionRequest, key: &str) -> Option<&'a str> {
    match &req.arguments {
        ToolInput::Map(map) => map.get(key).map(String::as_str),
        ToolInput::Text(_) => None,
    }
}
/// A3 (batch12 Advisory): every tool failure carries structured
/// [`ToolErrorInfo`] (`name = "GoalError"`, `code = GOAL_*`) so policy/replay
/// can route on the code without parsing the message.
fn fail(e: GoalError) -> ToolFailure {
    let code = e.code.as_str();
    ToolFailure::with_info(e.to_string(), ToolErrorInfo::new("GoalError", code))
}
fn fail_code(code: GoalErrorCode, message: impl Into<String>) -> ToolFailure {
    ToolFailure::with_info(message, ToolErrorInfo::new("GoalError", code.as_str()))
}
fn lock(ctx: &GoalToolContext) -> Result<std::sync::MutexGuard<'_, GoalStore>, ToolFailure> {
    ctx.store.lock().map_err(|_| {
        fail_code(
            GoalErrorCode::StateCorrupt,
            "GOAL_STATE_CORRUPT: goal store lock poisoned",
        )
    })
}

/// `get_goal` tool (`tool-goal/src/index.ts:208-220`).
pub fn get_goal_tool(ctx: GoalToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    ToolDefinition::new("get_goal", "Read the current goal, if any.", move |_req| {
        Ok(ToolExecutionSuccess::text(lock(&ctx)?.render()))
    }).with_declared_caps(caps)
}

/// `create_goal` tool (`tool-goal/src/index.ts:221-248`).
pub fn create_goal_tool(ctx: GoalToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    ToolDefinition::new("create_goal", "Create a goal from a direct human request.", move |req| {
        let objective = arg(req, "objective").ok_or_else(|| fail_code(GoalErrorCode::InvalidObjective, "GOAL_INVALID_OBJECTIVE: objective is required"))?;
        let max = match arg(req, "max_goal_rounds") {
            Some(v) => v.parse::<u64>().map_err(|_| fail_code(GoalErrorCode::InvalidMaxRounds, "GOAL_INVALID_MAX_ROUNDS: not a positive integer"))?,
            None => ctx.default_max_rounds,
        };
        let mut store = lock(&ctx)?;
        store.create(objective, max, (ctx.now_ms)()).map_err(fail)?;
        Ok(ToolExecutionSuccess::text(store.render()))
    }).with_declared_caps(caps)
}

/// `update_goal` tool (`tool-goal/src/index.ts:249-339`); edit/pause/resume need
/// `authority=human`, complete/blocked also allow `authority=agent` (authority.ts).
pub fn update_goal_tool(ctx: GoalToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    ToolDefinition::new("update_goal", "Update the current goal.", move |req| {
        let id = arg(req, "goal_id").ok_or_else(|| fail_code(GoalErrorCode::NotFound, "GOAL_NOT_FOUND: goal_id is required"))?.to_owned();
        let revision: u64 = arg(req, "revision").and_then(|v| v.parse().ok())
            .ok_or_else(|| fail_code(GoalErrorCode::StaleRevision, "GOAL_STALE_REVISION: revision must be a positive integer"))?;
        let action = arg(req, "action").ok_or_else(|| fail_code(GoalErrorCode::InvalidTransition, "GOAL_INVALID_TRANSITION: action is required"))?;
        let human = arg(req, "authority") == Some("human");
        if matches!(action, "edit" | "pause" | "resume") && !human {
            return Err(fail_code(GoalErrorCode::InvalidTransition, "GOAL_INVALID_TRANSITION: edit/pause/resume require a direct human request (authority=human)"));
        }
        let expected = GoalRef { id, revision };
        let now = (ctx.now_ms)();
        let mut store = lock(&ctx)?;
        match action {
            "edit" => {
                let max = match arg(req, "max_goal_rounds") {
                    Some(v) => Some(v.parse::<u64>().map_err(|_| fail_code(GoalErrorCode::InvalidMaxRounds, "GOAL_INVALID_MAX_ROUNDS: not a positive integer"))?),
                    None => None,
                };
                store.edit(&expected, arg(req, "objective"), max, now).map_err(fail)?;
            }
            "pause" => { store.pause(&expected, now).map_err(fail)?; }
            "resume" => { store.resume(&expected, now).map_err(fail)?; }
            "complete" => { store.complete(&expected, now).map_err(fail)?; }
            "blocked" => {
                let reason = arg(req, "blocked_reason")
                    .ok_or_else(|| fail_code(GoalErrorCode::InvalidBlockReason, "GOAL_INVALID_BLOCK_REASON: blocked_reason is required with action blocked"))?;
                store.block(&expected, GoalBlockReason::new("blocked", reason).map_err(fail)?, now).map_err(fail)?;
            }
            other => return Err(fail_code(GoalErrorCode::InvalidTransition, format!("GOAL_INVALID_TRANSITION: unknown action {other:?}"))),
        }
        Ok(ToolExecutionSuccess::text(store.render()))
    }).with_declared_caps(caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_replay_matches_incremental() {
        let mut store = GoalStore::new();
        let r1 = store.create("ship it", 3, 100).unwrap();
        let r2 = store.pause(&r1, 110).unwrap();
        let r3 = store.resume(&r2, 120).unwrap();
        let r4 = store.block(&r3, GoalBlockReason::new("needs-input", "waiting").unwrap(), 130).unwrap();
        let r5 = store.resume(&r4, 140).unwrap();
        store.complete(&r5, 150).unwrap();
        let folded = fold_goal(store.log()).unwrap();
        assert_eq!(folded.goal, store.state().goal);
        assert_eq!(folded.last_ref, store.state().last_ref);
        assert_eq!(store.activation(), GoalActivation::Disarmed);
    }

    #[test]
    fn stale_revision_and_invalid_transition_fail_closed() {
        let mut store = GoalStore::new();
        let r1 = store.create("ship it", 3, 100).unwrap();
        let stale = GoalRef { id: r1.id.clone(), revision: 99 };
        assert_eq!(store.pause(&stale, 110).unwrap_err().code, GoalErrorCode::StaleRevision);
        let r2 = store.pause(&r1, 110).unwrap();
        assert_eq!(store.pause(&r2, 120).unwrap_err().code, GoalErrorCode::InvalidTransition);
        assert_eq!(store.create("again", 1, 130).unwrap_err().code, GoalErrorCode::AlreadyExists);
    }

    #[test]
    fn clear_tombstone_and_id_reuse_rejected() {
        let mut store = GoalStore::new();
        let r1 = store.create("ship it", 3, 100).unwrap();
        store.clear(&r1, 110).unwrap();
        assert!(store.state().goal.is_none());
        let folded = fold_goal(store.log()).unwrap();
        assert!(folded.goal.is_none());
        assert!(folded.seen_goal_ids.contains(&r1.id));
    }

    #[test]
    fn rounds_admitted_sequentially_within_cap() {
        let mut store = GoalStore::new();
        let r1 = store.create("ship it", 2, 100).unwrap();
        let mut state = store.state().clone();
        apply_goal_round(&mut state, &GoalMessageSource { goal_id: r1.id.clone(), revision: 1, round: 1 }).unwrap();
        assert!(apply_goal_round(&mut state, &GoalMessageSource { goal_id: r1.id.clone(), revision: 1, round: 3 }).is_err());
        apply_goal_round(&mut state, &GoalMessageSource { goal_id: r1.id, revision: 1, round: 2 }).unwrap();
    }

    #[test]
    fn validation_rejects_bad_objective_and_reason() {
        let mut store = GoalStore::new();
        assert_eq!(store.create("  padded  ", 1, 0).unwrap_err().code, GoalErrorCode::InvalidObjective);
        assert!(GoalBlockReason::new("NotKebab", "x").is_err());
        assert!(GoalBlockReason::new("ok-code", " padded ").is_err());
    }

    #[test]
    fn snapshot_with_clear_operation_fails_closed_not_panic() {
        // A1: corrupt log entry must be Err(StateCorrupt), state untouched.
        let mut store = GoalStore::new();
        let r1 = store.create("ship it", 3, 100).unwrap();
        let mut state = store.state().clone();
        let corrupt = GoalChange::Snapshot {
            operation: GoalOperation::Clear,
            goal: state.goal.clone().unwrap(),
            rounds_started: 0,
            created_at: 100,
            updated_at: 110,
        };
        let err = apply_goal_change(&mut state, &corrupt).unwrap_err();
        assert_eq!(err.code, GoalErrorCode::StateCorrupt);
        assert_eq!(state.goal.as_ref().unwrap().goal_ref(), r1);
        // Replay of a log containing the corrupt entry also fails closed.
        let mut log = store.log().to_vec();
        log.push(corrupt);
        assert_eq!(fold_goal(&log).unwrap_err().code, GoalErrorCode::StateCorrupt);
    }

    #[test]
    fn render_escapes_rfc8259_and_surfaces_blocked_reason() {
        // A2: control chars / quote / backslash must be valid JSON escapes.
        assert_eq!(json_escape("a\"b\\c\nd\u{0001}e\u{0008}f\u{000c}g\th\ri"),
                   "\"a\\\"b\\\\c\\nd\\u0001e\\bf\\fg\\th\\ri\"");
        let mut store = GoalStore::new();
        let r1 = store.create("ship \"it\"\nnow\u{0002}", 3, 100).unwrap();
        let rendered = store.render();
        assert!(rendered.contains(r#"ship \"it\"\nnow\u0002"#), "{rendered}");
        assert!(rendered.contains("\"blockedReason\":null"), "{rendered}");
        assert!(!rendered.contains("\\u{"), "Rust-debug escape leaked: {rendered}");
        store.block(&r1, GoalBlockReason::new("needs-input", "waiting \"x\"").unwrap(), 110).unwrap();
        let rendered = store.render();
        assert!(rendered.contains(
            r#""blockedReason":{"code":"needs-input","message":"waiting \"x\""}"#
        ), "{rendered}");
        assert!(rendered.contains("\"phase\":\"blocked\""));
    }

    #[test]
    fn goal_tools_enforce_human_authority_and_structured_failures() {
        // A3: exercise all three tools through the real dispatch path.
        use harness_caps::{CapabilityGate, Grant};
        use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
        use harness_types::ToolCallId;
        use std::sync::atomic::{AtomicU64, Ordering};

        let clock = AtomicU64::new(1_000);
        let ctx = GoalToolContext::new(move || clock.fetch_add(10, Ordering::SeqCst));
        assert!(get_goal_tool(ctx.clone()).declared_caps().is_empty());
        let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _g = svc.register(get_goal_tool(ctx.clone())).unwrap();
        let _c = svc.register(create_goal_tool(ctx.clone())).unwrap();
        let _u = svc.register(update_goal_tool(ctx)).unwrap();
        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);
        let call = |id: &str, name: &str, args: Vec<(&str, &str)>| {
            svc.dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new(id).unwrap(),
                    name,
                    ToolInput::map(args),
                ),
                &gate,
            )
            .unwrap()
        };

        // get before create: null goal.
        let out = call("g1", "get_goal", vec![]);
        assert!(out.is_success());
        assert_eq!(out.content()[0], "{\"goal\":null}");

        // create missing objective: structured ToolErrorInfo.
        let out = call("g2", "create_goal", vec![]);
        let failure = out.as_failure().unwrap();
        let info = failure.error.info.as_ref().unwrap();
        assert_eq!(info.name, "GoalError");
        assert_eq!(info.code, "GOAL_INVALID_OBJECTIVE");

        let out = call("g3", "create_goal", vec![("objective", "ship it"), ("max_goal_rounds", "3")]);
        assert!(out.is_success(), "{:?}", out.content());
        assert!(out.content()[0].contains("\"id\":\"goal-1\""));

        // edit/pause/resume without authority=human are intercepted (agent + missing).
        for (id, args) in [
            ("g4", vec![("goal_id", "goal-1"), ("revision", "1"), ("action", "pause"), ("authority", "agent")]),
            ("g5", vec![("goal_id", "goal-1"), ("revision", "1"), ("action", "edit"), ("objective", "x")]),
            ("g6", vec![("goal_id", "goal-1"), ("revision", "1"), ("action", "resume"), ("authority", "agent")]),
        ] {
            let out = call(id, "update_goal", args);
            let info = out.as_failure().unwrap().error.info.as_ref().unwrap();
            assert_eq!(info.code, "GOAL_INVALID_TRANSITION", "{id}");
        }
        // State untouched by intercepted writes.
        let out = call("g7", "get_goal", vec![]);
        assert!(out.content()[0].contains("\"phase\":\"active\""));
        assert!(out.content()[0].contains("\"revision\":1"));

        // human pause + human resume succeed.
        let out = call("g8", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "1"), ("action", "pause"), ("authority", "human"),
        ]);
        assert!(out.is_success(), "{:?}", out.content());
        assert!(out.content()[0].contains("\"phase\":\"paused\""));
        let out = call("g9", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "2"), ("action", "resume"), ("authority", "human"),
        ]);
        assert!(out.is_success(), "{:?}", out.content());

        // agent may block (with blockedReason rendered) and complete.
        let out = call("g10", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "3"), ("action", "blocked"),
            ("authority", "agent"), ("blocked_reason", "waiting on input"),
        ]);
        assert!(out.is_success(), "{:?}", out.content());
        assert!(out.content()[0].contains("\"blockedReason\":{\"code\":\"blocked\""));
        let out = call("g11", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "4"), ("action", "resume"), ("authority", "human"),
        ]);
        assert!(out.is_success(), "{:?}", out.content());
        let out = call("g12", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "5"), ("action", "complete"), ("authority", "agent"),
        ]);
        assert!(out.is_success(), "{:?}", out.content());
        assert!(out.content()[0].contains("\"phase\":\"complete\""));

        // unknown action carries structured info too.
        let out = call("g13", "update_goal", vec![
            ("goal_id", "goal-1"), ("revision", "6"), ("action", "explode"), ("authority", "human"),
        ]);
        assert_eq!(out.as_failure().unwrap().error.info.as_ref().unwrap().code,
                   "GOAL_INVALID_TRANSITION");
    }
}
