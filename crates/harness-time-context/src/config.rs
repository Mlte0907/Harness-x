//! Configuration validation, durable projection state folding, throttling, and step-preparation
//! rendering for `time-context`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/time-context/src/index.ts:30-226`
//!     (`name`, `Config`, `timeContextStateSchema`, `renderText`, `validateRefreshInterval`,
//!     projection fold on `turn/start`, `turn/end`, `user/message`, `assistant/message`,
//!     `tool/result`, throttling, and `<system-reminder>` framing)
//!   - `upstream/dsh/packages/context/time-context/tests/time-context.spec.ts:175-540`
//!     (durable readings, baselines, mixed zones, backward clock, throttling, projection edges)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `TimeContextEvent`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero direct `Date.now()`/process TZ/Cordis I/O;
//!     caller injects clock, host zone, and `TimeZoneOffsetResolver`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps, zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts timezones and rendered text)

use std::fmt;

use harness_latest_reminder::{BuiltinTimeZoneResolver, TimeZoneOffsetResolver};

use crate::error::{TimeContextError, TimeContextErrorCode};
use crate::request_zone::{
    canonical_iana_alias, derive_browser_time_zone_context, render_browser_time_zone_context,
    BrowserTimeZoneContext, StepMessageSource, MAX_BROWSER_ZONES,
};
use crate::timestamp::{checked_elapsed_ms, format_duration_u64, format_timestamp_with_resolver};

/// Cordis plugin name matching DSH (`index.ts:30`).
pub const PLUGIN_NAME: &str = "time-context";

/// Required Cordis services matching DSH (`index.ts:47`).
pub const INJECT_SERVICES: [&str; 2] = ["agents", "sessionProjections"];

/// Session projection key matching DSH (`index.ts:144`).
pub const PROJECTION_KEY: &str = "timeContext";

/// Session projection state version matching DSH (`index.ts:145`).
pub const PROJECTION_STATE_VERSION: u32 = 3;

/// Default minimum milliseconds between durable injections (`index.ts:121`: 10 minutes).
pub const DEFAULT_REFRESH_INTERVAL_MS: u64 = 600_000;

/// ECMAScript `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), exact upper bound for `refreshIntervalMs`
/// (`index.ts:98`).
pub const JS_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Context source form matching DSH (`index.ts:219`).
pub const SOURCE_FORM: &str = "snapshot";

/// Opening frame tag (`index.ts:218`).
pub const SYSTEM_REMINDER_OPEN: &str = "<system-reminder>";

/// Closing frame tag (`index.ts:218`).
pub const SYSTEM_REMINDER_CLOSE: &str = "</system-reminder>";

/// User-facing `time-context` plugin configuration (`index.ts:50-55`).
///
/// Manual `Debug` redacts `time_zone`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TimeContextConfig {
    /// Fallback display zone when the open turn has no unique browser zone (`None` uses host zone).
    pub time_zone: Option<String>,
    /// Minimum milliseconds between durable injections (`None` defaults to `600_000`; `0` disables throttling).
    pub refresh_interval_ms: Option<u64>,
}

impl fmt::Debug for TimeContextConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeContextConfig")
            .field("time_zone_bytes", &self.time_zone.as_ref().map(String::len))
            .field("refresh_interval_ms", &self.refresh_interval_ms)
            .finish()
    }
}

impl TimeContextConfig {
    /// Validate a raw JSON/JS-style `f64` refresh interval fail-closed (`index.ts:97-103`,
    /// `time-context.spec.ts:390-397`).
    ///
    /// Rejects negative values, fractional values (e.g. `0.5`), `NaN`, `±Infinity`, and values
    /// exceeding `Number.MAX_SAFE_INTEGER`.
    pub fn from_raw(
        time_zone: Option<String>,
        refresh_interval_ms: Option<f64>,
    ) -> Result<Self, TimeContextError> {
        let parsed = match refresh_interval_ms {
            None => None,
            Some(v) => Some(validate_refresh_interval_f64(v)?),
        };
        Ok(Self {
            time_zone,
            refresh_interval_ms: parsed,
        })
    }

    /// Validate and resolve against [`BuiltinTimeZoneResolver`] (`index.ts:119-133`).
    pub fn resolve(
        &self,
        host_time_zone: Option<&str>,
    ) -> Result<ResolvedTimeContextConfig, TimeContextError> {
        self.resolve_with_resolver(host_time_zone, &BuiltinTimeZoneResolver)
    }

    /// Validate and resolve against a caller-supplied [`TimeZoneOffsetResolver`]
    /// (`index.ts:119-133`).
    pub fn resolve_with_resolver(
        &self,
        host_time_zone: Option<&str>,
        resolver: &dyn TimeZoneOffsetResolver,
    ) -> Result<ResolvedTimeContextConfig, TimeContextError> {
        let location = "harness-time-context::config::TimeContextConfig::resolve_with_resolver (upstream: index.ts:119-133)";
        let refresh_interval_ms = self
            .refresh_interval_ms
            .unwrap_or(DEFAULT_REFRESH_INTERVAL_MS);
        validate_refresh_interval_u64(refresh_interval_ms)?;

        let (raw_tz, is_explicit) = match self.time_zone.as_deref() {
            Some(tz) => (tz, true),
            None => match host_time_zone {
                Some(tz) if !tz.is_empty() => (tz, false),
                _ => {
                    return Err(TimeContextError::new(
                        TimeContextErrorCode::TimeContextInvalidConfig,
                        "time-context: failed to resolve the system time zone",
                        "available host process IANA time zone",
                        "missing or empty host time zone",
                        location,
                        "supply a valid host time zone or configure timeZone explicitly",
                    ));
                }
            },
        };

        // Fail closed at load time by verifying offset resolution and canonicalizing alias.
        if format_timestamp_with_resolver(0, raw_tz, resolver).is_err() {
            let msg = if is_explicit {
                "time-context: invalid IANA timeZone"
            } else {
                "time-context: failed to resolve the system time zone"
            };
            return Err(TimeContextError::new(
                TimeContextErrorCode::TimeContextInvalidConfig,
                msg,
                "supported IANA time zone",
                format!("unresolvable timeZone ({} bytes)", raw_tz.len()),
                location,
                "configure a supported IANA time zone or supply a host TimeZoneOffsetResolver",
            ));
        }

        let canonical = canonical_iana_alias(raw_tz).to_owned();
        Ok(ResolvedTimeContextConfig {
            fallback_time_zone: canonical,
            refresh_interval_ms,
        })
    }
}

/// Validate a `u64` refresh interval against `0..=JS_MAX_SAFE_INTEGER` (`index.ts:97-103`).
pub fn validate_refresh_interval_u64(refresh_interval_ms: u64) -> Result<u64, TimeContextError> {
    let location =
        "harness-time-context::config::validate_refresh_interval_u64 (upstream: index.ts:97-103)";
    if refresh_interval_ms > JS_MAX_SAFE_INTEGER {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidConfig,
            "time-context: refreshIntervalMs must be a non-negative safe integer",
            format!("0..={JS_MAX_SAFE_INTEGER}"),
            format!("{refresh_interval_ms}"),
            location,
            "set refreshIntervalMs to a non-negative integer <= Number.MAX_SAFE_INTEGER",
        ));
    }
    Ok(refresh_interval_ms)
}

/// Validate an `f64` refresh interval matching `Number.isSafeInteger(v) && v >= 0` (`index.ts:97-103`).
pub fn validate_refresh_interval_f64(refresh_interval_ms: f64) -> Result<u64, TimeContextError> {
    let location =
        "harness-time-context::config::validate_refresh_interval_f64 (upstream: index.ts:97-103)";
    if !refresh_interval_ms.is_finite()
        || refresh_interval_ms < 0.0
        || refresh_interval_ms.fract() != 0.0
        || refresh_interval_ms > (JS_MAX_SAFE_INTEGER as f64)
    {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidConfig,
            "time-context: refreshIntervalMs must be a non-negative safe integer",
            format!("non-negative safe integer in 0..={JS_MAX_SAFE_INTEGER}"),
            "invalid numeric refreshIntervalMs",
            location,
            "set refreshIntervalMs to a non-negative safe integer (or omit for 600000 ms)",
        ));
    }
    Ok(refresh_interval_ms as u64)
}

/// Validated runtime configuration (`index.ts:119-133`).
///
/// Manual `Debug` redacts `fallback_time_zone`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedTimeContextConfig {
    /// Resolved canonical fallback IANA time zone.
    pub fallback_time_zone: String,
    /// Validated refresh interval in milliseconds.
    pub refresh_interval_ms: u64,
}

impl fmt::Debug for ResolvedTimeContextConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedTimeContextConfig")
            .field("fallback_time_zone_bytes", &self.fallback_time_zone.len())
            .field("refresh_interval_ms", &self.refresh_interval_ms)
            .finish()
    }
}

/// Durable session projection state matching `timeContextStateSchema` (`index.ts:32-44,146-153`).
///
/// Manual `Debug` redacts `browser_time_zones`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TimeContextProjectionState {
    /// Time of the latest model-visible event (user/assistant message, tool result), or `None`.
    pub last_message_time: Option<i64>,
    /// Time of this plugin's latest durable injection, or `None`.
    pub last_injection_time: Option<i64>,
    /// Latest injection time in the open turn, or `None` before that turn receives one.
    pub last_turn_injection_time: Option<i64>,
    /// Latest entered turn; `None` before any `turn/start` record.
    pub browser_turn: Option<u64>,
    /// Distinct raw reported zones in encounter order; validation remains request-time.
    pub browser_time_zones: Vec<String>,
}

impl fmt::Debug for TimeContextProjectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeContextProjectionState")
            .field("last_message_time", &self.last_message_time)
            .field("last_injection_time", &self.last_injection_time)
            .field("last_turn_injection_time", &self.last_turn_injection_time)
            .field("browser_turn", &self.browser_turn)
            .field("browser_time_zones_count", &self.browser_time_zones.len())
            .finish()
    }
}

/// Closed set of session log events folded by the `timeContext` projection (`index.ts:154-179`).
#[derive(Clone, PartialEq, Eq)]
pub enum TimeContextEvent {
    /// `turn/start` with turn number.
    TurnStart { turn: u64 },
    /// `turn/end`.
    TurnEnd,
    /// `user/message` with timestamp, whether `source.kind === 'time-context'`, and optional
    /// user-reported `clientTimeZone`.
    UserMessage {
        time_ms: i64,
        is_time_context: bool,
        client_time_zone: Option<String>,
    },
    /// `assistant/message` with timestamp.
    AssistantMessage { time_ms: i64 },
    /// `tool/result` with timestamp.
    ToolResult { time_ms: i64 },
    /// Any other session event (no-op).
    Other,
}

impl fmt::Debug for TimeContextEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TurnStart { turn } => f.debug_struct("TurnStart").field("turn", turn).finish(),
            Self::TurnEnd => f.write_str("TurnEnd"),
            Self::UserMessage {
                time_ms,
                is_time_context,
                client_time_zone,
            } => f
                .debug_struct("UserMessage")
                .field("time_ms", time_ms)
                .field("is_time_context", is_time_context)
                .field(
                    "client_time_zone_bytes",
                    &client_time_zone.as_ref().map(String::len),
                )
                .finish(),
            Self::AssistantMessage { time_ms } => f
                .debug_struct("AssistantMessage")
                .field("time_ms", time_ms)
                .finish(),
            Self::ToolResult { time_ms } => f
                .debug_struct("ToolResult")
                .field("time_ms", time_ms)
                .finish(),
            Self::Other => f.write_str("Other"),
        }
    }
}

impl TimeContextProjectionState {
    /// Fold one session event into the projection state (`index.ts:154-179`).
    ///
    /// Preserves raw reported browser zones without validating them at fold time (matching
    /// `time-context.spec.ts:462-486`), bounded by [`MAX_BROWSER_ZONES`].
    pub fn apply_event(&mut self, event: &TimeContextEvent) -> Result<(), TimeContextError> {
        let location =
            "harness-time-context::config::TimeContextProjectionState::apply_event (upstream: index.ts:154-179)";
        match event {
            TimeContextEvent::TurnStart { turn } => {
                self.last_turn_injection_time = None;
                self.browser_turn = Some(*turn);
                self.browser_time_zones.clear();
            }
            TimeContextEvent::TurnEnd => {
                self.last_turn_injection_time = None;
            }
            TimeContextEvent::UserMessage {
                time_ms,
                is_time_context,
                client_time_zone,
            } => {
                self.last_message_time = Some(*time_ms);
                if self.browser_turn.is_some() {
                    if let Some(tz) = client_time_zone {
                        if !self.browser_time_zones.iter().any(|existing| existing == tz) {
                            if self.browser_time_zones.len() >= MAX_BROWSER_ZONES {
                                return Err(TimeContextError::new(
                                    TimeContextErrorCode::TimeContextInvalidInput,
                                    "browser time zones in turn exceed MAX_BROWSER_ZONES",
                                    format!("<= {MAX_BROWSER_ZONES} distinct zones"),
                                    format!("{} zones", self.browser_time_zones.len()),
                                    location,
                                    "bound distinct reported browser time zones per turn",
                                ));
                            }
                            self.browser_time_zones.push(tz.clone());
                        }
                    }
                }
                if *is_time_context {
                    self.last_injection_time = Some(*time_ms);
                    self.last_turn_injection_time = Some(*time_ms);
                }
            }
            TimeContextEvent::AssistantMessage { time_ms }
            | TimeContextEvent::ToolResult { time_ms } => {
                self.last_message_time = Some(*time_ms);
            }
            TimeContextEvent::Other => {}
        }
        Ok(())
    }
}

/// Whether a step injection should be throttled based on the prior durable injection time
/// (`index.ts:191-196`).
///
/// Backward wall-clock movement (`now_ms < last_injection`) is never throttled
/// (`time-context.spec.ts:288-300`).
pub fn should_throttle(
    last_injection_time: Option<i64>,
    now_ms: i64,
    refresh_interval_ms: u64,
) -> bool {
    if refresh_interval_ms == 0 {
        return false;
    }
    let Some(last) = last_injection_time else {
        return false;
    };
    if now_ms < last {
        return false;
    }
    let elapsed = i128::from(now_ms) - i128::from(last);
    elapsed < i128::from(refresh_interval_ms)
}

/// Render the 3-line unframed time-context body (`index.ts:82-94`).
pub fn render_time_context_text(
    now_ms: i64,
    turn: u64,
    step: u64,
    previous_ms: Option<i64>,
    selected_time_zone: &str,
    browser_context: &BrowserTimeZoneContext,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<String, TimeContextError> {
    let timestamp = format_timestamp_with_resolver(now_ms, selected_time_zone, resolver)?;
    let elapsed = match previous_ms {
        None => "unavailable".to_owned(),
        Some(prev) => format_duration_u64(checked_elapsed_ms(now_ms, prev)),
    };
    let baseline = if step == 1 {
        "model-visible message"
    } else {
        "step context"
    };
    let browser_text = render_browser_time_zone_context(browser_context);
    Ok(format!(
        "Time sampled while preparing turn {turn}, step {step}: {timestamp}\n{browser_text}\nElapsed since the preceding {baseline}: {elapsed}."
    ))
}

/// One structured snapshot section recorded on the durable time-context source (`index.ts:219`).
///
/// Manual `Debug` redacts `text`.
#[derive(Clone, PartialEq, Eq)]
pub struct TimeContextSection {
    /// Section producer name (`"time-context"`).
    pub name: &'static str,
    /// Unframed 3-line reading text.
    pub text: String,
}

impl fmt::Debug for TimeContextSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeContextSection")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Durable attribution source matching DSH (`index.ts:219`).
#[derive(Clone, PartialEq, Eq)]
pub struct TimeContextSource {
    /// Producer kind (`"time-context"`).
    pub kind: &'static str,
    /// Context form (`"snapshot"`).
    pub form: &'static str,
    /// Snapshot sections.
    pub sections: Vec<TimeContextSection>,
}

impl fmt::Debug for TimeContextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeContextSource")
            .field("kind", &self.kind)
            .field("form", &self.form)
            .field("sections_count", &self.sections.len())
            .finish()
    }
}

/// Framed `<system-reminder>` message and durable attribution (`index.ts:216-220`).
///
/// Manual `Debug` redacts `text`.
#[derive(Clone, PartialEq, Eq)]
pub struct FramedTimeContext {
    /// Framed `<system-reminder>\n<body>\n</system-reminder>` text.
    pub text: String,
    /// Durable attribution metadata carrying the unframed body.
    pub source: TimeContextSource,
}

impl fmt::Debug for FramedTimeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedTimeContext")
            .field("text_bytes", &self.text.len())
            .field("source", &self.source)
            .finish()
    }
}

/// Caller-supplied step inputs for [`prepare_time_context_step`] (`index.ts:182-222`).
#[derive(Clone, PartialEq, Eq)]
pub struct TimeContextStepRequest<'a> {
    /// Current turn number (1-indexed in DSH).
    pub turn: u64,
    /// Current step number within the turn (1-indexed in DSH).
    pub step: u64,
    /// Injected wall-clock epoch milliseconds.
    pub now_ms: i64,
    /// Whether the downstream `agent/pre-step` decision was rejected.
    pub decision_rejected: bool,
    /// Whether the step's abort signal has already fired.
    pub aborted: bool,
    /// Messages proposed for the step being prepared.
    pub proposed_messages: &'a [StepMessageSource],
}

impl fmt::Debug for TimeContextStepRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimeContextStepRequest")
            .field("turn", &self.turn)
            .field("step", &self.step)
            .field("now_ms", &self.now_ms)
            .field("decision_rejected", &self.decision_rejected)
            .field("aborted", &self.aborted)
            .field("proposed_messages_count", &self.proposed_messages.len())
            .finish()
    }
}

/// Pure step-preparation logic mirroring `index.ts:182-222`.
///
/// Returns `Ok(None)` when the decision is rejected, aborted, or throttled; returns `Ok(Some(_))`
/// with the framed `<system-reminder>` reading otherwise; fails closed if any reported browser
/// zone is invalid/noncanonical or timestamp formatting fails.
pub fn prepare_time_context_step(
    config: &ResolvedTimeContextConfig,
    state: &TimeContextProjectionState,
    request: &TimeContextStepRequest<'_>,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<Option<FramedTimeContext>, TimeContextError> {
    let location =
        "harness-time-context::config::prepare_time_context_step (upstream: index.ts:182-222)";
    if request.decision_rejected || request.aborted {
        return Ok(None);
    }
    if should_throttle(
        state.last_injection_time,
        request.now_ms,
        config.refresh_interval_ms,
    ) {
        return Ok(None);
    }
    let previous_ms = if request.step == 1 {
        state.last_message_time
    } else {
        state.last_turn_injection_time
    };
    let browser = derive_browser_time_zone_context(
        request.proposed_messages,
        &state.browser_time_zones,
        resolver,
    )?;
    let selected_time_zone = match &browser {
        BrowserTimeZoneContext::Resolved { time_zone } => time_zone.as_str(),
        BrowserTimeZoneContext::Mixed { .. } | BrowserTimeZoneContext::Missing => {
            config.fallback_time_zone.as_str()
        }
    };
    let body = render_time_context_text(
        request.now_ms,
        request.turn,
        request.step,
        previous_ms,
        selected_time_zone,
        &browser,
        resolver,
    )?;
    if body.contains(SYSTEM_REMINDER_CLOSE) || body.contains('\0') {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "rendered time-context body violated frame invariants",
            "frame-safe reading body without NUL or </system-reminder>",
            format!("{} bytes", body.len()),
            location,
            "ensure timeZone contains only canonical IANA identifier characters",
        ));
    }
    let framed = format!("{SYSTEM_REMINDER_OPEN}\n{body}\n{SYSTEM_REMINDER_CLOSE}");
    Ok(Some(FramedTimeContext {
        text: framed,
        source: TimeContextSource {
            kind: PLUGIN_NAME,
            form: SOURCE_FORM,
            sections: vec![TimeContextSection {
                name: PLUGIN_NAME,
                text: body,
            }],
        },
    }))
}
