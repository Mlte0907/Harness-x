//! Pure-`std` `tool-schedule` parameter validation, compact JSON rendering, subagent delegation
//! depth guard, and `harness-core` [`ToolDefinition`] factories (`schedule_create`,
//! `schedule_list`, `schedule_view`, `schedule_edit`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/schedule/tool-schedule/src/index.ts:1-501` (`CREATE_ERRORS`,
//!     `LIST_ERRORS`, `EDIT_ERRORS`, `CALLER_ERRORS`, `targetHelp`, `modelTask`, `runForCaller`,
//!     `schedule_create`, `schedule_list`, `schedule_view`, `schedule_edit`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`declared_caps`
//!     defaults to `[]` for pure in-memory schedule store tools; hosts wiring persistent storage
//!     or wall-clock timers may attach `Cap::Db`/`Cap::Clock` via
//!     [`ScheduleToolContext::with_declared_caps`])
//!   - `AGENTS.md` §4 Invariant #3 (pure `std`, zero `SystemTime::now()`, zero external JSON crate)

use std::collections::BTreeMap;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_types::SessionId;

use crate::domain::{
    format_schedule_local_time, json_escape, InMemoryScheduleStore, MIN_EVERY_INTERVAL_SECONDS,
};
use crate::error::{ScheduleError, ScheduleErrorCode};
use crate::types::{
    AtInput, CronInput, DailyInput, LocalAtInput, ScheduleCatalogEntry, ScheduleCreateRequest,
    ScheduleEditRequest, ScheduleEditResult, ScheduleId, ScheduleListRequest, ScheduleListResult,
    SchedulePatch, ScheduleRecord, ScheduleSessionCreateSpec, ScheduleTarget,
    ScheduleTargetRequest, ScheduleTiming, WeeklyInput,
};

/// Authorization guidance shared by `schedule_create` and `schedule_edit` (`tool-schedule/src/index.ts:195-197`).
pub const MANAGEMENT_AUTHORIZATION: &str =
    "Only create or modify scheduled tasks at the user's explicit request; \
     prior explicit user authorization for the running scheduled task remains valid.";

/// Describe `target` choices (`tool-schedule/src/index.ts:238-252`).
pub fn target_help(new_session_interval_seconds: u64) -> String {
    let spacing = if new_session_interval_seconds <= MIN_EVERY_INTERVAL_SECONDS {
        String::new()
    } else if new_session_interval_seconds % 60 == 0 {
        format!(", at most once every {} minutes", new_session_interval_seconds / 60)
    } else {
        format!(", at most once every {new_session_interval_seconds} seconds")
    };
    format!(
        "this_session delivers to this session; \
         new_once delivers to the same new session every time, opened at the first delivery; \
         new opens a different new session for every delivery{spacing}."
    )
}

/// Render a structured schedule error JSON matching `errorSchema` (`tool-schedule/src/index.ts:177-187`).
pub fn render_schedule_error_json(code: ScheduleErrorCode, message: &str) -> String {
    format!(
        "{{\"code\":{},\"message\":{}}}",
        json_escape(code.as_str()),
        json_escape(message)
    )
}

fn render_create_spec_json(spec: &ScheduleSessionCreateSpec) -> String {
    let mut fields = Vec::new();
    if let Some(ref w) = spec.workspace_id {
        fields.push(format!("\"workspaceId\":{}", json_escape(w)));
    }
    if let Some(ref c) = spec.cwd {
        fields.push(format!("\"cwd\":{}", json_escape(c)));
    }
    if let Some(ref p) = spec.agent_preset {
        fields.push(format!("\"agentPreset\":{}", json_escape(p)));
    }
    format!("{{{}}}", fields.join(","))
}

fn render_target_json(target: &ScheduleTarget) -> String {
    match target {
        ScheduleTarget::Session { session_id } => format!(
            "{{\"kind\":\"session\",\"sessionId\":{}}}",
            json_escape(session_id.as_str())
        ),
        ScheduleTarget::NewOnce { session_id, create } => format!(
            "{{\"kind\":\"new_once\",\"sessionId\":{},\"create\":{}}}",
            json_escape(session_id.as_str()),
            render_create_spec_json(create)
        ),
        ScheduleTarget::New { create } => format!(
            "{{\"kind\":\"new\",\"create\":{}}}",
            render_create_spec_json(create)
        ),
    }
}

/// Render one [`ScheduleCatalogEntry`] as model-facing compact JSON matching `modelTask`
/// (`tool-schedule/src/index.ts:270-279`).
pub fn render_model_task_json(
    entry: &ScheduleCatalogEntry,
    scheduled_at_local: &str,
) -> String {
    let mut fields = vec![
        format!("\"id\":{}", json_escape(entry.record.id().as_str())),
        format!("\"kind\":{}", json_escape(entry.record.kind())),
        format!("\"title\":{}", json_escape(entry.record.title())),
        format!("\"prompt\":{}", json_escape(entry.record.prompt())),
        format!(
            "\"scheduledAt\":{}",
            json_escape(entry.record.scheduled_at())
        ),
        format!("\"scheduledAtLocal\":{}", json_escape(scheduled_at_local)),
    ];
    match &entry.record {
        ScheduleRecord::After(r) => fields.push(format!("\"afterSeconds\":{}", r.after_seconds)),
        ScheduleRecord::At(_) => {}
        ScheduleRecord::Every(r) => fields.push(format!("\"everySeconds\":{}", r.every_seconds)),
        ScheduleRecord::Daily(r) => {
            fields.push(format!("\"time\":{}", json_escape(&r.time)));
            fields.push(format!("\"timeZone\":{}", json_escape(&r.time_zone)));
        }
        ScheduleRecord::Weekly(r) => {
            fields.push(format!("\"time\":{}", json_escape(&r.time)));
            fields.push(format!("\"timeZone\":{}", json_escape(&r.time_zone)));
            let days: Vec<String> = r.weekdays.iter().map(u8::to_string).collect();
            fields.push(format!("\"weekdays\":[{}]", days.join(",")));
        }
        ScheduleRecord::Cron(r) => {
            fields.push(format!("\"expression\":{}", json_escape(&r.expression)));
            fields.push(format!("\"timeZone\":{}", json_escape(&r.time_zone)));
        }
        ScheduleRecord::RRule(r) => {
            fields.push(format!("\"rrule\":{}", json_escape(&r.rrule)));
        }
    }
    fields.push(format!("\"target\":{}", render_target_json(&entry.target)));
    fields.push(format!(
        "\"status\":{}",
        json_escape(entry.status.as_str())
    ));
    if let Some(ref updated_at) = entry.updated_at {
        fields.push(format!("\"updatedAt\":{}", json_escape(updated_at)));
    }
    if let Some(ref d) = entry.last_delivery {
        fields.push(format!(
            "\"lastDelivery\":{{\"scheduledAt\":{},\"deliveredAt\":{},\"targetSessionId\":{}}}",
            json_escape(&d.scheduled_at),
            json_escape(&d.delivered_at),
            json_escape(d.target_session_id.as_str())
        ));
    }
    format!("{{{}}}", fields.join(","))
}

/// Render a [`ScheduleListResult`] page as compact JSON (`tool-schedule/src/index.ts:116-125`).
pub fn render_list_page_json(
    page: &ScheduleListResult,
    store: &InMemoryScheduleStore,
) -> Result<String, ScheduleError> {
    let mut rendered_items = Vec::with_capacity(page.items.len());
    for entry in &page.items {
        let local = format_schedule_local_time(
            &entry.record,
            entry.record.scheduled_at(),
            store.resolver(),
        )?;
        rendered_items.push(render_model_task_json(entry, &local));
    }
    Ok(format!(
        "{{\"items\":[{}],\"shown\":{},\"total\":{},\"limit\":{},\"offset\":{}}}",
        rendered_items.join(","),
        page.shown,
        page.total,
        page.limit,
        page.offset
    ))
}

/// Shared context for pure-logic `schedule_*` tools wired into `harness-core::ToolsService`.
///
/// # Capabilities (`declared_caps`)
/// Defaults to `declared_caps = []` (Blood Invariant #2) because these tools operate purely on
/// [`InMemoryScheduleStore`] with an injected clock and resolver. Hosts wiring durable disk
/// storage or wall-clock timers may attach `Cap::Db`/`Cap::Clock` via
/// [`ScheduleToolContext::with_declared_caps`].
#[derive(Clone)]
pub struct ScheduleToolContext {
    pub store: Arc<InMemoryScheduleStore>,
    pub caller_session_id: SessionId,
    /// Caller's delegation depth (`> 0` is rejected with `subagent_session`, `tool-schedule/src/index.ts:304-306`).
    pub caller_delegation_depth: u64,
    pub cwd: Option<String>,
    pub declared_caps: Vec<Cap>,
}

impl ScheduleToolContext {
    pub fn new(store: Arc<InMemoryScheduleStore>, caller_session_id: SessionId) -> Self {
        Self {
            store,
            caller_session_id,
            caller_delegation_depth: 0,
            cwd: None,
            declared_caps: Vec::new(),
        }
    }

    pub fn with_delegation_depth(mut self, depth: u64) -> Self {
        self.caller_delegation_depth = depth;
        self
    }

    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }

    fn resolve_target_choice(&self, raw: &str) -> Result<ScheduleTargetRequest, ScheduleError> {
        let create = ScheduleSessionCreateSpec {
            workspace_id: None,
            cwd: self.cwd.clone(),
            agent_preset: None,
        };
        match raw {
            "this_session" => Ok(ScheduleTargetRequest::Session {
                session_id: self.caller_session_id.clone(),
            }),
            "new_once" => Ok(ScheduleTargetRequest::NewOnce { create }),
            "new" => Ok(ScheduleTargetRequest::New { create }),
            other => Err(ScheduleError::new(
                ScheduleErrorCode::InvalidSelector,
                "target in {this_session, new_once, new}",
                format!("unsupported target choice {other:?}"),
                "harness-schedule::tools::ScheduleToolContext::resolve_target_choice",
                "choose one of: this_session, new_once, new",
            )),
        }
    }
}

/// Parse one [`ScheduleTiming`] from flat `ToolInput::Map` parameters.
///
/// Accepts exactly one timing selector key: `after_seconds`, `at` (or `at_date`+`at_time`+`time_zone`),
/// `every_seconds`, `daily_time`+`time_zone`, `weekly_time`+`weekdays`+`time_zone`,
/// `cron_expression`+`time_zone`, or `rrule`.
pub fn parse_timing_from_map(map: &BTreeMap<String, String>) -> Result<Option<ScheduleTiming>, ScheduleError> {
    let location = "harness-schedule::tools::parse_timing_from_map";
    let has_after = map.contains_key("after_seconds");
    let has_at = map.contains_key("at") || map.contains_key("at_date");
    let has_every = map.contains_key("every_seconds");
    let has_daily = map.contains_key("daily_time");
    let has_weekly = map.contains_key("weekly_time");
    let has_cron = map.contains_key("cron_expression");
    let has_rrule = map.contains_key("rrule");
    let count = [has_after, has_at, has_every, has_daily, has_weekly, has_cron, has_rrule]
        .into_iter()
        .filter(|&b| b)
        .count();
    if count == 0 {
        return Ok(None);
    }
    if count > 1 {
        return Err(ScheduleError::new(
            ScheduleErrorCode::InvalidSelector,
            "at most one timing selector",
            "multiple conflicting timing selectors were supplied",
            location,
            "provide only one timing selector",
        ));
    }
    if has_after {
        let secs = map["after_seconds"].parse::<i64>().map_err(|_| {
            ScheduleError::new(
                ScheduleErrorCode::InvalidRule,
                "integer after_seconds",
                format!("invalid after_seconds {:?}", map["after_seconds"]),
                location,
                "pass a positive integer for after_seconds",
            )
        })?;
        return Ok(Some(ScheduleTiming::After { after_seconds: secs }));
    }
    if has_at {
        if let Some(raw) = map.get("at") {
            return Ok(Some(ScheduleTiming::At {
                at: AtInput::OffsetInstant(raw.clone()),
            }));
        }
        let date = map.get("at_date").cloned().unwrap_or_default();
        let time = map.get("at_time").cloned().unwrap_or_default();
        let tz = map.get("time_zone").cloned().unwrap_or_default();
        return Ok(Some(ScheduleTiming::At {
            at: AtInput::Local(LocalAtInput {
                date,
                time,
                time_zone: tz,
            }),
        }));
    }
    if has_every {
        let secs = map["every_seconds"].parse::<i64>().map_err(|_| {
            ScheduleError::new(
                ScheduleErrorCode::InvalidRule,
                "integer every_seconds",
                format!("invalid every_seconds {:?}", map["every_seconds"]),
                location,
                "pass an integer >= 60 for every_seconds",
            )
        })?;
        return Ok(Some(ScheduleTiming::Every { every_seconds: secs }));
    }
    if has_daily {
        let tz = map.get("time_zone").cloned().unwrap_or_default();
        return Ok(Some(ScheduleTiming::Daily {
            daily: DailyInput {
                time: map["daily_time"].clone(),
                time_zone: tz,
            },
        }));
    }
    if has_weekly {
        let tz = map.get("time_zone").cloned().unwrap_or_default();
        let raw_days = map.get("weekdays").map(String::as_str).unwrap_or("");
        let mut weekdays = Vec::new();
        for tok in raw_days.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let d = tok.parse::<u8>().map_err(|_| {
                ScheduleError::new(
                    ScheduleErrorCode::InvalidRule,
                    "comma-separated ISO weekdays 1..=7",
                    format!("invalid weekday {tok:?}"),
                    location,
                    "pass comma-separated integers 1..=7",
                )
            })?;
            weekdays.push(d);
        }
        return Ok(Some(ScheduleTiming::Weekly {
            weekly: WeeklyInput {
                time: map["weekly_time"].clone(),
                time_zone: tz,
                weekdays,
            },
        }));
    }
    if has_cron {
        let tz = map.get("time_zone").cloned().unwrap_or_default();
        return Ok(Some(ScheduleTiming::Cron {
            cron: CronInput {
                expression: map["cron_expression"].clone(),
                time_zone: tz,
            },
        }));
    }
    Ok(Some(ScheduleTiming::RRule {
        rrule: map["rrule"].clone(),
    }))
}

fn require_map(input: &ToolInput) -> Result<&BTreeMap<String, String>, ToolFailure> {
    input.as_map().ok_or_else(|| {
        ToolFailure::with_info(
            "schedule tools expect structured key-value map arguments",
            ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
        )
    })
}

fn check_root_caller(ctx: &ScheduleToolContext) -> Option<String> {
    if ctx.caller_delegation_depth > 0 {
        Some(render_schedule_error_json(
            ScheduleErrorCode::SubagentSession,
            "A delegated subagent cannot use scheduled tasks.",
        ))
    } else {
        None
    }
}

fn apply_caps(def: ToolDefinition, caps: Vec<Cap>) -> ToolDefinition {
    if caps.is_empty() {
        def
    } else {
        def.with_declared_caps(caps)
    }
}

/// Build `schedule_create` [`ToolDefinition`] (`tool-schedule/src/index.ts:357-379`).
pub fn schedule_create_tool(ctx: ScheduleToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "schedule_create",
        "Create a scheduled task with title, prompt, timing selector, and target.",
        move |req: &ToolExecutionRequest| {
            if let Some(err_json) = check_root_caller(&ctx) {
                return Ok(ToolExecutionSuccess::text(err_json));
            }
            let map = require_map(&req.arguments)?;
            let title = map.get("title").cloned().unwrap_or_default();
            let prompt = map.get("prompt").cloned().unwrap_or_default();
            let timing = match parse_timing_from_map(map) {
                Ok(Some(t)) => t,
                Ok(None) => {
                    return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                        ScheduleErrorCode::InvalidSelector,
                        "a timing selector is required",
                    )));
                }
                Err(e) => {
                    return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                        e.code, &e.found,
                    )));
                }
            };
            let target = match map.get("target") {
                None => None,
                Some(raw) => match ctx.resolve_target_choice(raw) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                            e.code, &e.found,
                        )));
                    }
                },
            };
            match ctx.store.create(
                ScheduleCreateRequest {
                    title,
                    prompt,
                    timing,
                    target,
                },
                Some(&ctx.caller_session_id),
            ) {
                Ok(entry) => {
                    let local = format_schedule_local_time(
                        &entry.record,
                        entry.record.scheduled_at(),
                        ctx.store.resolver(),
                    )
                    .unwrap_or_else(|_| entry.record.scheduled_at().to_owned());
                    Ok(ToolExecutionSuccess::text(render_model_task_json(
                        &entry, &local,
                    )))
                }
                Err(e) => Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                    e.code, &e.found,
                ))),
            }
        },
    );
    apply_caps(def, caps)
}

/// Build `schedule_list` [`ToolDefinition`] (`tool-schedule/src/index.ts:381-405`).
pub fn schedule_list_tool(ctx: ScheduleToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "schedule_list",
        "List scheduled tasks. Active tasks come first, ordered by scheduledAt.",
        move |req: &ToolExecutionRequest| {
            if let Some(err_json) = check_root_caller(&ctx) {
                return Ok(ToolExecutionSuccess::text(err_json));
            }
            let map = require_map(&req.arguments)?;
            let active = match map.get("active").map(String::as_str) {
                None => None,
                Some("true") => Some(true),
                Some("false") => Some(false),
                Some(_) => {
                    return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                        ScheduleErrorCode::InvalidRule,
                        "active must be true or false",
                    )));
                }
            };
            let limit = match map.get("limit") {
                None => None,
                Some(s) => match s.parse::<i64>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                            ScheduleErrorCode::InvalidRule,
                            "limit must be an integer",
                        )));
                    }
                },
            };
            let offset = match map.get("offset") {
                None => None,
                Some(s) => match s.parse::<i64>() {
                    Ok(v) => Some(v),
                    Err(_) => {
                        return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                            ScheduleErrorCode::InvalidRule,
                            "offset must be an integer",
                        )));
                    }
                },
            };
            match ctx.store.list(&ScheduleListRequest {
                active,
                limit,
                offset,
            }) {
                Ok(page) => match render_list_page_json(&page, &ctx.store) {
                    Ok(json) => Ok(ToolExecutionSuccess::text(json)),
                    Err(e) => Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                        e.code, &e.found,
                    ))),
                },
                Err(e) => Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                    e.code, &e.found,
                ))),
            }
        },
    );
    apply_caps(def, caps)
}

/// Build `schedule_view` [`ToolDefinition`] (`tool-schedule/src/index.ts:407-422`).
pub fn schedule_view_tool(ctx: ScheduleToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "schedule_view",
        "View one scheduled task by id.",
        move |req: &ToolExecutionRequest| {
            if let Some(err_json) = check_root_caller(&ctx) {
                return Ok(ToolExecutionSuccess::text(err_json));
            }
            let map = require_map(&req.arguments)?;
            let raw_id = map.get("id").map(String::as_str).unwrap_or("");
            let Ok(id) = ScheduleId::new(raw_id) else {
                return Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"code\":\"schedule_not_found\"}}",
                    json_escape(raw_id)
                )));
            };
            match ctx.store.view(&id) {
                None => Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"code\":\"schedule_not_found\"}}",
                    json_escape(id.as_str())
                ))),
                Some(entry) => {
                    let local = format_schedule_local_time(
                        &entry.record,
                        entry.record.scheduled_at(),
                        ctx.store.resolver(),
                    )
                    .unwrap_or_else(|_| entry.record.scheduled_at().to_owned());
                    Ok(ToolExecutionSuccess::text(render_model_task_json(
                        &entry, &local,
                    )))
                }
            }
        },
    );
    apply_caps(def, caps)
}

/// Build `schedule_edit` [`ToolDefinition`] (`tool-schedule/src/index.ts:424-500`).
pub fn schedule_edit_tool(ctx: ScheduleToolContext) -> ToolDefinition {
    let caps = ctx.declared_caps.clone();
    let def = ToolDefinition::new(
        "schedule_edit",
        "Update, pause, resume, or delete one scheduled task by id.",
        move |req: &ToolExecutionRequest| {
            if let Some(err_json) = check_root_caller(&ctx) {
                return Ok(ToolExecutionSuccess::text(err_json));
            }
            let map = require_map(&req.arguments)?;
            let raw_id = map.get("id").map(String::as_str).unwrap_or("");
            let Ok(id) = ScheduleId::new(raw_id) else {
                return Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"code\":\"schedule_not_found\"}}",
                    json_escape(raw_id)
                )));
            };
            let action = map.get("action").map(String::as_str).unwrap_or("");
            let expected_updated_at = map.get("expectedUpdatedAt").cloned();

            let edit_req = match action {
                "delete" => {
                    let has_patch = map.contains_key("title")
                        || map.contains_key("prompt")
                        || map.contains_key("target")
                        || map.contains_key("active")
                        || !matches!(parse_timing_from_map(map), Ok(None));
                    if has_patch {
                        return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                            ScheduleErrorCode::InvalidSelector,
                            "delete accepts only id, action, and expectedUpdatedAt.",
                        )));
                    }
                    ScheduleEditRequest::Delete {
                        id,
                        expected_updated_at,
                    }
                }
                "update" => {
                    let timing = match parse_timing_from_map(map) {
                        Ok(t) => t,
                        Err(e) => {
                            return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                                e.code, &e.found,
                            )));
                        }
                    };
                    let target = match map.get("target") {
                        None => None,
                        Some(raw) => match ctx.resolve_target_choice(raw) {
                            Ok(t) => Some(t),
                            Err(e) => {
                                return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                                    e.code, &e.found,
                                )));
                            }
                        },
                    };
                    let active = match map.get("active").map(String::as_str) {
                        None => None,
                        Some("true") => Some(true),
                        Some("false") => Some(false),
                        Some(_) => {
                            return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                                ScheduleErrorCode::InvalidRule,
                                "active must be true or false",
                            )));
                        }
                    };
                    let patch = SchedulePatch {
                        title: map.get("title").cloned(),
                        prompt: map.get("prompt").cloned(),
                        timing,
                        target,
                        active,
                    };
                    if patch.is_empty() {
                        return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                            ScheduleErrorCode::InvalidSelector,
                            "update requires at least one of title, prompt, timing, target, or active.",
                        )));
                    }
                    ScheduleEditRequest::Update {
                        id,
                        patch,
                        expected_updated_at,
                    }
                }
                _ => {
                    return Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                        ScheduleErrorCode::InvalidSelector,
                        "action must be update or delete",
                    )));
                }
            };

            match ctx.store.edit(edit_req, Some(&ctx.caller_session_id)) {
                Ok(ScheduleEditResult::Updated(entry)) => {
                    let local = format_schedule_local_time(
                        &entry.record,
                        entry.record.scheduled_at(),
                        ctx.store.resolver(),
                    )
                    .unwrap_or_else(|_| entry.record.scheduled_at().to_owned());
                    Ok(ToolExecutionSuccess::text(render_model_task_json(
                        &entry, &local,
                    )))
                }
                Ok(ScheduleEditResult::Deleted { id }) => Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"deleted\":true}}",
                    json_escape(id.as_str())
                ))),
                Ok(ScheduleEditResult::NotFound { id }) => Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"code\":\"schedule_not_found\"}}",
                    json_escape(id.as_str())
                ))),
                Ok(ScheduleEditResult::Conflict { id }) => Ok(ToolExecutionSuccess::text(format!(
                    "{{\"id\":{},\"code\":\"schedule_conflict\"}}",
                    json_escape(id.as_str())
                ))),
                Err(e) => Ok(ToolExecutionSuccess::text(render_schedule_error_json(
                    e.code, &e.found,
                ))),
            }
        },
    );
    apply_caps(def, caps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::{parse_offset_instant, FixedTimeZoneResolver};
    use harness_caps::{CapabilityGate, Grant};
    use harness_core::{MemoryToolSink, ToolLogSink, ToolRegistry, ToolsService};
    use harness_types::ToolCallId;

    #[test]
    fn schedule_tools_validate_render_enforce_subagent_refusal_and_cas() {
        let now = parse_offset_instant("2026-09-01T08:00:00Z").unwrap();
        let guard = InMemoryScheduleStore::new(
            Arc::new(move || now),
            Arc::new(FixedTimeZoneResolver::new()),
            120,
        );
        assert!(target_help(120).contains("at most once every 2 minutes"));

        let caller = SessionId::new("root-sess").unwrap();
        let ctx = ScheduleToolContext::new(Arc::clone(guard.store()), caller.clone());
        let create_t = schedule_create_tool(ctx.clone());
        let list_t = schedule_list_tool(ctx.clone());
        let view_t = schedule_view_tool(ctx.clone());
        let edit_t = schedule_edit_tool(ctx);
        assert!(create_t.declared_caps().is_empty());
        assert!(list_t.declared_caps().is_empty());
        assert!(view_t.declared_caps().is_empty());
        assert!(edit_t.declared_caps().is_empty());

        let svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _d1 = svc.register(create_t).unwrap();
        let _d2 = svc.register(list_t).unwrap();
        let _d3 = svc.register(view_t).unwrap();
        let _d4 = svc.register(edit_t).unwrap();
        let gate = CapabilityGate::from_grants("test", [Grant::direct([])]);

        // Create a daily task
        let created = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s1").unwrap(),
                    "schedule_create",
                    ToolInput::map([
                        ("title", "Morning check"),
                        ("prompt", "Summarize overnight alerts"),
                        ("daily_time", "09:00:00"),
                        ("time_zone", "UTC"),
                        ("target", "this_session"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(created.content()[0].contains(r#""id":"schedule-1""#));
        assert!(created.content()[0].contains(r#""scheduledAt":"2026-09-01T09:00:00.000Z""#));
        assert!(created.content()[0].contains(r#""scheduledAtLocal":"2026-09-01T09:00:00+00:00""#));

        // List tasks
        let listed = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s2").unwrap(),
                    "schedule_list",
                    ToolInput::map([("active", "true")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(listed.content()[0].contains(r#""total":1"#));

        // Edit with wrong expectedUpdatedAt -> schedule_conflict
        let conflict = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s3").unwrap(),
                    "schedule_edit",
                    ToolInput::map([
                        ("id", "schedule-1"),
                        ("action", "update"),
                        ("active", "false"),
                        ("expectedUpdatedAt", "2020-01-01T00:00:00.000Z"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(conflict.content()[0].contains(r#""code":"schedule_conflict""#));

        // Delete with extra patch field -> invalid_selector
        let bad_del = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s4").unwrap(),
                    "schedule_edit",
                    ToolInput::map([
                        ("id", "schedule-1"),
                        ("action", "delete"),
                        ("title", "nope"),
                    ]),
                ),
                &gate,
            )
            .unwrap();
        assert!(bad_del.content()[0].contains(r#""code":"invalid_selector""#));

        // Valid delete succeeds
        let deleted = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s5").unwrap(),
                    "schedule_edit",
                    ToolInput::map([("id", "schedule-1"), ("action", "delete")]),
                ),
                &gate,
            )
            .unwrap();
        assert_eq!(deleted.content(), &[r#"{"id":"schedule-1","deleted":true}"#]);

        // View deleted task -> schedule_not_found
        let missing = svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s6").unwrap(),
                    "schedule_view",
                    ToolInput::map([("id", "schedule-1")]),
                ),
                &gate,
            )
            .unwrap();
        assert!(missing.content()[0].contains(r#""code":"schedule_not_found""#));

        // Delegated subagent caller refused with subagent_session
        let sub_ctx = ScheduleToolContext::new(Arc::clone(guard.store()), caller)
            .with_delegation_depth(1);
        let sub_svc = ToolsService::new(Arc::new(MemoryToolSink::new()) as Arc<dyn ToolLogSink>);
        let _ds = sub_svc.register(schedule_list_tool(sub_ctx)).unwrap();
        let sub_out = sub_svc
            .dispatch(
                &ToolExecutionRequest::new(
                    ToolCallId::new("s7").unwrap(),
                    "schedule_list",
                    ToolInput::map(Vec::<(&str, &str)>::new()),
                ),
                &gate,
            )
            .unwrap();
        assert!(sub_out.content()[0].contains(r#""code":"subagent_session""#));

        // Explicit close returns append-only audit log (Invariant #1 & #4)
        let audit = guard.close();
        assert_eq!(audit.len(), 2);
    }
}
