//! `harness-todo` — pure-std todo whole-list validation, projection fold,
//! stale-list reminder, and `todo_write` tool pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/todo/tool-todo/src/types.ts:1-48` (`TodoItem`,
//!     `todo/write` event, `todos` projection key)
//!   - `upstream/dsh/packages/todo/tool-todo/src/index.ts:1-256` (`Config`,
//!     `describe`, `toTodoList`, projection fold, `todo_write` tool)
//!   - `upstream/dsh/packages/todo/tool-todo/src/reminder.ts:1-180`
//!     (reminder constants, `renderReminder`, reminder fold)
//!   - `upstream/dsh/packages/todo/tool-todo/src/client.ts:1-10` (type re-export only)
//! - **Blood discipline** (`blood 0.0.23`): AGENTS.md §4 invariants #1
//!   (whole-list snapshot is the logged state; replay is last-write-wins),
//!   #2 (`declared_caps = []` default), #4 (whole-list replacement, no
//!   partial mutation); `upstream/blood-guide/ownership.txt:42-48`,
//!   `effects.txt:5-23`, `packages.txt:15-30`.
//! - **Deferred** (recorded in `docs/tasks/M2-batch13.yaml`): client/live
//!   wiring — Cordis plugin registration, session append, pre-step reminder
//!   injection, and the browser client projection. This crate is the pure
//!   logic those seams will call.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use harness_caps::Cap;
pub use harness_types::json_escape;
use harness_core::tools::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};

/// Model-facing name of the todo replacement tool (`reminder.ts:14`).
pub const TODO_WRITE_TOOL_NAME: &str = "todo_write";
/// Default completed assistant messages between todo writes/reminders (`reminder.ts:16`).
pub const DEFAULT_REMINDER_INTERVAL_STEPS: u64 = 64;
/// Default maximum characters in one complete reminder (`reminder.ts:18`).
pub const DEFAULT_MAX_REMINDER_CHARS: usize = 16 * 1024;

const REMINDER_GUIDANCE: &str = "An open task list has remained unchanged while the work continued. Reconcile it with actual progress before proceeding when the list is still useful. Invoke `todo_write` with `todos` set to the entire replacement array: move finished work to `completed` as soon as it finishes, mark work currently underway `in_progress`, and leave later work `pending`. Rebuild the array when its items no longer match the task. If tracking adds no value, clear the recorded list with `todos: []`. Keep this maintenance note out of the response to the user.";

fn reminder_prefix() -> String {
    format!("<system-reminder>\n{REMINDER_GUIDANCE}\n\nCurrent todo list:")
}
const REMINDER_SUFFIX: &str = "</system-reminder>";
const TRUNCATION_NOTICE: &str =
    "[todo items outside this excerpt omitted; rebuild or clear the list instead of guessing their contents]";

/// Minimum character cap retaining fixed guidance + truncation marker
/// (`reminder.ts:43-47`). Computed over Unicode scalar values; upstream
/// counts UTF-16 code units (see known_differences).
pub fn min_reminder_chars() -> usize {
    [reminder_prefix(), TRUNCATION_NOTICE.to_owned(), REMINDER_SUFFIX.to_owned()]
        .join("\n")
        .chars()
        .count()
}

/// Structured todo error (AGENTS.md §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodoError {
    pub code: TodoErrorCode,
    pub expected: String,
    pub found: String,
    pub location: &'static str,
    pub fix_hint: &'static str,
}
impl TodoError {
    fn new(
        code: TodoErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location: "harness-todo (upstream: packages/todo/tool-todo/src/index.ts)",
            fix_hint,
        }
    }
    pub fn as_str(&self) -> &'static str {
        self.code.as_str()
    }
}
impl std::fmt::Display for TodoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: expected {}, found {} at {} ({})",
            self.code.as_str(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint
        )
    }
}
impl std::error::Error for TodoError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TodoErrorCode {
    /// `ToolArgsError` at the schema/validation boundary (`index.ts:120-144`).
    InvalidArgs,
    /// `ToolContextUnavailableError`: non-agent caller (`index.ts:232-236`).
    ContextUnavailable,
    /// Invalid deployment config (`index.ts:67-82`).
    InvalidConfig,
    /// In-memory store lock poisoned (own-design host seam).
    StateCorrupt,
}
impl TodoErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgs => "INVALID_ARGS",
            Self::ContextUnavailable => "TOOL_CONTEXT_UNAVAILABLE",
            Self::InvalidConfig => "TODO_INVALID_CONFIG",
            Self::StateCorrupt => "TODO_STATE_CORRUPT",
        }
    }
    fn tool_name(self) -> &'static str {
        match self {
            Self::InvalidArgs => "ToolArgsError",
            Self::ContextUnavailable => "ToolContextUnavailableError",
            Self::InvalidConfig | Self::StateCorrupt => "TodoError",
        }
    }
}

fn err(code: TodoErrorCode, expected: impl Into<String>, found: impl Into<String>, hint: &'static str) -> TodoError {
    TodoError::new(code, expected, found, hint)
}

/// Lifecycle state (`types.ts:23-28`, `index.ts:41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TodoStatus {
    Pending,
    InProgress,
    Completed,
}
impl TodoStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
        }
    }
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pending" => Some(Self::Pending),
            "in_progress" => Some(Self::InProgress),
            "completed" => Some(Self::Completed),
            _ => None,
        }
    }
}

/// One todo entry (`types.ts:23-28`): deliberately no id/priority — the list
/// is replaced wholesale on every write (last-write-wins).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TodoItem {
    pub content: String,
    pub status: TodoStatus,
}

/// Raw model-supplied item before canonicalization (`index.ts:120`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawTodoItem {
    pub content: String,
    pub status: String,
}

/// Advisory stale-list reminder configuration (`index.ts:44-51`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReminderConfig {
    pub enabled: bool,
    pub interval_steps: u64,
    pub max_reminder_chars: usize,
}
impl Default for ReminderConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_steps: DEFAULT_REMINDER_INTERVAL_STEPS,
            max_reminder_chars: DEFAULT_MAX_REMINDER_CHARS,
        }
    }
}

/// Model-facing todo tool configuration (`index.ts:54-65`).
/// `allow_parallel_in_progress` is a required deployment choice upstream;
/// here it must be supplied explicitly to [`TodoConfig::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TodoConfig {
    pub allow_parallel_in_progress: bool,
    pub reminder: ReminderConfig,
}
impl TodoConfig {
    pub fn new(allow_parallel_in_progress: bool) -> Self {
        Self {
            allow_parallel_in_progress,
            reminder: ReminderConfig::default(),
        }
    }
    /// Validate config bounds (`index.ts:67-82`): interval >= 1,
    /// max chars >= [`min_reminder_chars`].
    pub fn validate(&self) -> Result<(), TodoError> {
        if self.reminder.interval_steps < 1 {
            return Err(err(
                TodoErrorCode::InvalidConfig,
                "reminder.intervalSteps >= 1",
                self.reminder.interval_steps.to_string(),
                "set interval_steps to at least 1",
            ));
        }
        if self.reminder.max_reminder_chars < min_reminder_chars() {
            return Err(err(
                TodoErrorCode::InvalidConfig,
                format!("reminder.maxReminderChars >= {}", min_reminder_chars()),
                self.reminder.max_reminder_chars.to_string(),
                "raise max_reminder_chars to retain guidance + truncation marker",
            ));
        }
        Ok(())
    }
}

/// Model-facing tool description (`index.ts:84-108`); only the active-status
/// clause varies with the parallel policy.
pub fn describe(allow_parallel: bool) -> String {
    let head = "Record and update a task list to plan multi-step work and show progress; skip it for trivial single-step tasks. Add one todo per concrete step before you start. ";
    let clause = if allow_parallel {
        "While work remains, keep the todos being worked on `in_progress`, several only when work runs in parallel. "
    } else {
        "While work remains, keep exactly one todo `in_progress`. "
    };
    format!("{head}{clause}Mark each todo `completed` as soon as it is done.")
}

/// Canonicalize a raw list (`index.ts:120-144` `toTodoList`): trimmed
/// non-empty unique content, valid status enum, at most one `in_progress`
/// unless parallel work is allowed. Fail-closed on the first violation.
pub fn to_todo_list(raw: &[RawTodoItem], allow_parallel: bool) -> Result<Vec<TodoItem>, TodoError> {
    let mut todos = Vec::with_capacity(raw.len());
    let mut seen = BTreeSet::new();
    let mut active = 0usize;
    for (index, item) in raw.iter().enumerate() {
        let content = item.content.trim();
        if content.is_empty() {
            return Err(err(
                TodoErrorCode::InvalidArgs,
                "non-empty todo content",
                format!("todos[{index}].content must be a non-empty string"),
                "supply a short imperative content line",
            ));
        }
        if !seen.insert(content.to_owned()) {
            return Err(err(
                TodoErrorCode::InvalidArgs,
                "unique todo content",
                format!("todos[{index}].content duplicates {}", json_escape(content)),
                "merge or rename the duplicate todo",
            ));
        }
        let status = TodoStatus::parse(&item.status).ok_or_else(|| {
            err(
                TodoErrorCode::InvalidArgs,
                "status in pending|in_progress|completed",
                format!("todos[{index}].status = {:?}", item.status),
                "use pending, in_progress, or completed",
            )
        })?;
        if status == TodoStatus::InProgress {
            active += 1;
        }
        todos.push(TodoItem {
            content: content.to_owned(),
            status,
        });
    }
    if !allow_parallel && active > 1 {
        return Err(err(
            TodoErrorCode::InvalidArgs,
            "at most one in_progress todo",
            format!("at most one task may be in_progress (got {active})"),
            "keep exactly one todo in_progress, or enable allow_parallel_in_progress",
        ));
    }
    Ok(todos)
}

/// Status counts in the tool output (`index.ts:196-205,238-246`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TodoCounts {
    pub pending: usize,
    pub in_progress: usize,
    pub completed: usize,
}
pub fn count_todos(todos: &[TodoItem]) -> TodoCounts {
    let mut counts = TodoCounts::default();
    for todo in todos {
        match todo.status {
            TodoStatus::Pending => counts.pending += 1,
            TodoStatus::InProgress => counts.in_progress += 1,
            TodoStatus::Completed => counts.completed += 1,
        }
    }
    counts
}

/// Model-facing render of a write result (`index.ts:207-210`).
pub fn render_write_result(todos: &[TodoItem]) -> String {
    let counts = count_todos(todos);
    format!(
        "Updated todo list: {} pending, {} in progress, {} completed.",
        counts.pending, counts.in_progress, counts.completed
    )
}

/// `todos` projection fold (`index.ts:164-176`): latest `todo/write` wins,
/// cleared by the next `turn/start` (`turn/end` keeps the checklist),
/// `None` before the first write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TodoProjection {
    pub todos: Option<Vec<TodoItem>>,
}
impl TodoProjection {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn apply_write(&mut self, todos: Vec<TodoItem>) {
        self.todos = Some(todos);
    }
    pub fn apply_turn_start(&mut self) {
        self.todos = None;
    }
    /// `turn/end` deliberately keeps the finished checklist visible.
    pub fn apply_turn_end(&mut self) {}
}

/// Reminder fold state (`reminder.ts:55-58,122-145`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TodoReminderState {
    pub unfinished_todos: Option<Vec<TodoItem>>,
    pub assistant_messages_since_anchor: u64,
}
impl TodoReminderState {
    pub fn new() -> Self {
        Self::default()
    }
    /// `todo/write`: anchor resets; all-completed (or empty) clears unfinished.
    pub fn apply_write(&mut self, todos: &[TodoItem]) {
        self.unfinished_todos = if todos.iter().any(|t| t.status != TodoStatus::Completed) {
            Some(todos.to_vec())
        } else {
            None
        };
        self.assistant_messages_since_anchor = 0;
    }
    /// A reminder injection re-anchors the interval.
    pub fn apply_reminder_injected(&mut self) {
        self.assistant_messages_since_anchor = 0;
    }
    /// Completed model step; only counts while unfinished todos exist.
    pub fn apply_assistant_message(&mut self) {
        if self.unfinished_todos.is_some() {
            self.assistant_messages_since_anchor =
                self.assistant_messages_since_anchor.saturating_add(1);
        }
    }
    /// Whether a reminder is due (`reminder.ts:158-159`).
    pub fn reminder_due(&self, interval_steps: u64) -> bool {
        self.unfinished_todos.is_some()
            && self.assistant_messages_since_anchor >= interval_steps
    }
}

/// Render one reminder, truncating around the first unfinished item when it
/// exceeds `max_chars` (`reminder.ts:66-100`). Total function (batch13 B3):
/// empty lists and budgets below [`min_reminder_chars`] return the fixed
/// frame truncated to `max_chars` instead of panicking; config validation
/// still enforces the minimum for the live path.
pub fn render_reminder(todos: &[TodoItem], max_chars: usize) -> String {
    if todos.is_empty() || max_chars < min_reminder_chars() {
        let frame = [reminder_prefix(), TRUNCATION_NOTICE.to_owned(), REMINDER_SUFFIX.to_owned()]
            .join("\n");
        return frame.chars().take(max_chars).collect();
    }
    let prefix = reminder_prefix();
    let lines: Vec<String> = todos
        .iter()
        .enumerate()
        .map(|(i, todo)| format!("{}. [{}] {}", i + 1, todo.status.as_str(), json_escape(&todo.content)))
        .collect();
    let complete = [vec![prefix.clone()], lines.clone(), vec![REMINDER_SUFFIX.to_owned()]]
        .concat()
        .join("\n");
    if complete.chars().count() <= max_chars {
        return complete;
    }
    let first_unfinished = todos
        .iter()
        .position(|t| t.status != TodoStatus::Completed)
        .unwrap_or(lines.len().saturating_sub(1));
    let mut before: Vec<String> = lines[..first_unfinished].to_vec();
    let anchor = lines[first_unfinished].clone();
    let after: Vec<String> = lines[first_unfinished + 1..].to_vec();
    let mut kept: Vec<String> = Vec::new();
    let mut chars = min_reminder_chars();
    let take = |line: &str, prepend: bool, kept: &mut Vec<String>, chars: &mut usize| -> bool {
        let line_chars = 1 + line.chars().count();
        if *chars + line_chars > max_chars {
            return false;
        }
        if prepend {
            kept.insert(0, line.to_owned());
        } else {
            kept.push(line.to_owned());
        }
        *chars += line_chars;
        true
    };
    if take(&anchor, false, &mut kept, &mut chars) {
        if let Some(adjacent) = before.last().cloned() {
            if take(&adjacent, true, &mut kept, &mut chars) {
                before.pop();
            } else {
                before.clear();
            }
        }
        for line in &after {
            if !take(line, false, &mut kept, &mut chars) {
                break;
            }
        }
        for line in before.iter().rev() {
            if !take(line, true, &mut kept, &mut chars) {
                break;
            }
        }
    }
    [vec![prefix], kept, vec![TRUNCATION_NOTICE.to_owned(), REMINDER_SUFFIX.to_owned()]]
        .concat()
        .join("\n")
}

/// In-memory todo store: projection + reminder fold + append-only write log
/// (own-design host seam; live session append deferred).
#[derive(Debug, Default)]
pub struct TodoStore {
    projection: TodoProjection,
    reminder: TodoReminderState,
    log: Vec<Vec<TodoItem>>,
}
impl TodoStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn projection(&self) -> &TodoProjection {
        &self.projection
    }
    pub fn reminder_state(&self) -> &TodoReminderState {
        &self.reminder
    }
    /// Append-only `todo/write` snapshots (Invariant #1).
    pub fn log(&self) -> &[Vec<TodoItem>] {
        &self.log
    }
    pub fn write(&mut self, todos: Vec<TodoItem>) {
        self.reminder.apply_write(&todos);
        self.projection.apply_write(todos.clone());
        self.log.push(todos);
    }
    pub fn turn_start(&mut self) {
        self.projection.apply_turn_start();
    }
}

/// Tool context; `declared_caps = []` by default (Invariant #2 — the tool
/// only touches in-memory session state, no host caps).
#[derive(Clone)]
pub struct TodoToolContext {
    pub store: Arc<Mutex<TodoStore>>,
    pub config: TodoConfig,
    /// Whether the caller owns an agent session (`index.ts:232-236`).
    pub has_agent_session: bool,
    pub declared_caps: Vec<Cap>,
}
impl TodoToolContext {
    pub fn new(config: TodoConfig) -> Self {
        Self {
            store: Arc::new(Mutex::new(TodoStore::new())),
            config,
            has_agent_session: true,
            declared_caps: Vec::new(),
        }
    }
    pub fn without_agent_session(mut self) -> Self {
        self.has_agent_session = false;
        self
    }
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

fn fail(e: TodoError) -> ToolFailure {
    let (name, code) = (e.code.tool_name(), e.code.as_str());
    ToolFailure::with_info(e.found.clone(), ToolErrorInfo::new(name, code))
}

/// Parse the own-design `ToolInput::Map` encoding of `todos`: newline-separated
/// `status<TAB>content` lines (empty string = clear the list). The upstream
/// JSON-schema array shape is deferred with live wiring; validation semantics
/// after parsing are exactly [`to_todo_list`]'s.
fn parse_todos_arg(raw: &str) -> Vec<RawTodoItem> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.lines()
        .map(|line| match line.split_once('\t') {
            Some((status, content)) => RawTodoItem {
                content: content.to_owned(),
                status: status.to_owned(),
            },
            None => RawTodoItem {
                content: line.to_owned(),
                status: String::new(),
            },
        })
        .collect()
}

/// `todo_write` tool (`index.ts:177-255`). Whole-list replacement; a
/// non-agent caller is rejected rather than silently no-oping.
pub fn todo_write_tool(ctx: TodoToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let description = describe(ctx.config.allow_parallel_in_progress);
    ToolDefinition::new(TODO_WRITE_TOOL_NAME, description, move |req: &ToolExecutionRequest| {
        let raw = match &req.arguments {
            ToolInput::Map(map) => map.get("todos").map(String::as_str),
            ToolInput::Text(_) => None,
        }
        .ok_or_else(|| {
            fail(err(
                TodoErrorCode::InvalidArgs,
                "todos argument (complete replacement list)",
                "todos is required",
                "supply the COMPLETE task list, replacing any previous list",
            ))
        })?;
        let todos = to_todo_list(&parse_todos_arg(raw), ctx.config.allow_parallel_in_progress)
            .map_err(fail)?;
        if !ctx.has_agent_session {
            return Err(fail(err(
                TodoErrorCode::ContextUnavailable,
                "owning agent session",
                "todo_write requires an owning agent session",
                "call todo_write from an agent session",
            )));
        }
        let rendered = render_write_result(&todos);
        let mut store = ctx.store.lock().map_err(|_| {
            fail(err(
                TodoErrorCode::StateCorrupt,
                "unpoisoned todo store lock",
                "todo store lock poisoned",
                "restart the session",
            ))
        })?;
        store.write(todos);
        Ok(ToolExecutionSuccess::text(rendered))
    })
    .with_declared_caps(caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(items: &[(&str, &str)]) -> Vec<RawTodoItem> {
        items
            .iter()
            .map(|(content, status)| RawTodoItem {
                content: (*content).to_owned(),
                status: (*status).to_owned(),
            })
            .collect()
    }

    #[test]
    fn validation_trims_rejects_empty_duplicate_bad_status_and_parallel() {
        let todos = to_todo_list(&raw(&[("  a  ", "pending"), ("b", "in_progress")]), false).unwrap();
        assert_eq!(todos[0].content, "a");
        assert!(to_todo_list(&raw(&[("   ", "pending")]), false).is_err());
        let dup = to_todo_list(&raw(&[("a", "pending"), (" a ", "completed")]), false).unwrap_err();
        assert!(dup.found.contains("duplicates"), "{}", dup.found);
        assert!(to_todo_list(&raw(&[("a", "doing")]), false).is_err());
        // Single-active discipline vs parallel deployment choice.
        let two_active = raw(&[("a", "in_progress"), ("b", "in_progress")]);
        let err = to_todo_list(&two_active, false).unwrap_err();
        assert!(err.found.contains("at most one task may be in_progress (got 2)"));
        assert_eq!(to_todo_list(&two_active, true).unwrap().len(), 2);
        // Empty list is a valid clear.
        assert!(to_todo_list(&[], false).unwrap().is_empty());
    }

    #[test]
    fn describe_counts_and_render_match_upstream() {
        assert!(describe(false).contains("keep exactly one todo `in_progress`"));
        assert!(describe(true).contains("several only when work runs in parallel"));
        let todos = to_todo_list(
            &raw(&[("a", "pending"), ("b", "in_progress"), ("c", "completed"), ("d", "completed")]),
            false,
        )
        .unwrap();
        assert_eq!(
            count_todos(&todos),
            TodoCounts { pending: 1, in_progress: 1, completed: 2 }
        );
        assert_eq!(
            render_write_result(&todos),
            "Updated todo list: 1 pending, 1 in progress, 2 completed."
        );
    }

    #[test]
    fn projection_last_write_wins_and_turn_start_clears() {
        let mut store = TodoStore::new();
        assert_eq!(store.projection().todos, None);
        store.write(to_todo_list(&raw(&[("a", "in_progress")]), false).unwrap());
        store.write(to_todo_list(&raw(&[("a", "completed"), ("b", "pending")]), false).unwrap());
        assert_eq!(store.projection().todos.as_ref().unwrap().len(), 2);
        assert_eq!(store.log().len(), 2);
        store.projection.apply_turn_end();
        assert!(store.projection().todos.is_some(), "turn/end keeps checklist");
        store.turn_start();
        assert_eq!(store.projection().todos, None);
    }

    #[test]
    fn reminder_fold_anchors_and_due_threshold() {
        let mut state = TodoReminderState::new();
        state.apply_assistant_message();
        assert_eq!(state.assistant_messages_since_anchor, 0, "no unfinished -> no count");
        state.apply_write(&to_todo_list(&raw(&[("a", "in_progress")]), false).unwrap());
        for _ in 0..63 {
            state.apply_assistant_message();
        }
        assert!(!state.reminder_due(DEFAULT_REMINDER_INTERVAL_STEPS));
        state.apply_assistant_message();
        assert!(state.reminder_due(DEFAULT_REMINDER_INTERVAL_STEPS));
        state.apply_reminder_injected();
        assert!(!state.reminder_due(DEFAULT_REMINDER_INTERVAL_STEPS));
        // All-completed write clears unfinished and re-anchors.
        state.apply_write(&to_todo_list(&raw(&[("a", "completed")]), false).unwrap());
        assert_eq!(state.unfinished_todos, None);
        assert_eq!(state.assistant_messages_since_anchor, 0);
    }

    #[test]
    fn render_reminder_full_and_truncated_around_first_unfinished() {
        let todos = to_todo_list(&raw(&[("a", "completed"), ("b \"x\"", "in_progress")]), false).unwrap();
        let full = render_reminder(&todos, DEFAULT_MAX_REMINDER_CHARS);
        assert!(full.starts_with("<system-reminder>\nAn open task list"));
        assert!(full.contains(r#"1. [completed] "a""#));
        assert!(full.contains(r#"2. [in_progress] "b \"x\"""#));
        assert!(full.ends_with("</system-reminder>"));

        // Truncation: many long completed items before/after the anchor.
        let mut items: Vec<RawTodoItem> = (0..20)
            .map(|i| RawTodoItem {
                content: format!("done-{i}-{}", "x".repeat(80)),
                status: "completed".to_owned(),
            })
            .collect();
        items.push(RawTodoItem { content: "anchor".to_owned(), status: "in_progress".to_owned() });
        items.extend((0..20).map(|i| RawTodoItem {
            content: format!("later-{i}-{}", "y".repeat(80)),
            status: "pending".to_owned(),
        }));
        let todos = to_todo_list(&items, false).unwrap();
        let cap = min_reminder_chars() + 400;
        let rendered = render_reminder(&todos, cap);
        assert!(rendered.chars().count() <= cap, "{}", rendered.chars().count());
        assert!(rendered.contains("[in_progress] \"anchor\""), "anchor kept: {rendered}");
        assert!(rendered.contains("todo items outside this excerpt omitted"));
    }

    #[test]
    fn config_validation_bounds() {
        assert!(TodoConfig::new(false).validate().is_ok());
        let mut cfg = TodoConfig::new(true);
        cfg.reminder.interval_steps = 0;
        assert_eq!(cfg.validate().unwrap_err().code, TodoErrorCode::InvalidConfig);
        cfg.reminder.interval_steps = 1;
        cfg.reminder.max_reminder_chars = min_reminder_chars() - 1;
        assert!(cfg.validate().is_err());
        cfg.reminder.max_reminder_chars = min_reminder_chars();
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn todo_write_tool_dispatch_and_non_agent_rejection() {
        use harness_caps::{CapabilityGate, Grant};
        use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
        use harness_types::ToolCallId;

        let ctx = TodoToolContext::new(TodoConfig::new(false));
        let tool = todo_write_tool(ctx.clone());
        assert_eq!(tool.name(), "todo_write");
        assert!(tool.declared_caps().is_empty());
        assert!(tool.description().contains("exactly one todo"));
        let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _d = svc.register(tool).unwrap();
        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);
        let call = |id: &str, todos: &str| {
            svc.dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new(id).unwrap(),
                    "todo_write",
                    ToolInput::map([("todos", todos)]),
                ),
                &gate,
            )
            .unwrap()
        };
        let out = call("t1", "pending\twrite code\nin_progress\ttest it\ncompleted\tplan");
        assert!(out.is_success(), "{:?}", out.content());
        assert_eq!(out.content()[0], "Updated todo list: 1 pending, 1 in progress, 1 completed.");
        assert_eq!(ctx.store.lock().unwrap().projection().todos.as_ref().unwrap().len(), 3);
        // Two in_progress rejected with structured info; store untouched.
        let out = call("t2", "in_progress\ta\nin_progress\tb");
        let info = out.as_failure().unwrap().error.info.as_ref().unwrap();
        assert_eq!(info.name, "ToolArgsError");
        assert_eq!(info.code, "INVALID_ARGS");
        assert_eq!(ctx.store.lock().unwrap().log().len(), 1);
        // Clear with empty list.
        let out = call("t3", "");
        assert_eq!(out.content()[0], "Updated todo list: 0 pending, 0 in progress, 0 completed.");

        // Non-agent caller rejected.
        let svc2 = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _d2 = svc2
            .register(todo_write_tool(
                TodoToolContext::new(TodoConfig::new(false)).without_agent_session(),
            ))
            .unwrap();
        let out = svc2
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("t4").unwrap(),
                    "todo_write",
                    ToolInput::map([("todos", "pending\ta")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(
            out.as_failure().unwrap().error.info.as_ref().unwrap().code,
            "TOOL_CONTEXT_UNAVAILABLE"
        );
    }

    #[test]
    fn render_reminder_empty_and_tiny_budget_do_not_panic() {
        // B3 regression: previously lines[first_unfinished] panicked.
        assert_eq!(render_reminder(&[], 0), "");
        let frame = render_reminder(&[], DEFAULT_MAX_REMINDER_CHARS);
        assert!(frame.contains("Current todo list:"));
        let todos = to_todo_list(&raw(&[("a", "pending")]), false).unwrap();
        for cap in [0, 1, min_reminder_chars() - 1] {
            let out = render_reminder(&todos, cap);
            assert!(out.chars().count() <= cap, "cap {cap}: {}", out.chars().count());
        }
    }
}
