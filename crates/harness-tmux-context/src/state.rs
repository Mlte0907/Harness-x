//! Configuration validation, durable projection folding, change suppression, and step admission
//! for `tmux-context`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/tmux-context/src/index.ts:28-42,160-242`
//!     (`name`, `inject`, `Config`, `validateRefreshInterval`, `tmuxContextStateSchema`,
//!     projection fold, pre-step gating, change suppression, snapshot attribution)
//!   - `upstream/dsh/packages/context/tmux-context/tests/tmux-context.spec.ts:214-488`
//!     (step-1 gating, state change suppression, refreshIntervalMs throttling, prior-reading
//!     resilience, config validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `TmuxContextEvent`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero shell/process/clock/Cordis I/O; caller
//!     injects `now_ms`, `exit_code`, and `stdout`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps, zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts rendered readings and tmux state)

use std::fmt;

use crate::error::{TmuxContextError, TmuxContextErrorCode};
use crate::parser::{parse_tmux_output, render_reading, render_state, TmuxLocation};

/// Cordis plugin name matching DSH (`index.ts:28`).
pub const PLUGIN_NAME: &str = "tmux-context";

/// Required Cordis services matching DSH (`index.ts:31`).
pub const INJECT_SERVICES: [&str; 2] = ["agents", "sessionProjections"];

/// Session projection key matching DSH (`index.ts:189`).
pub const PROJECTION_KEY: &str = "tmuxContext";

/// Session projection state version matching DSH (`index.ts:190`).
pub const PROJECTION_STATE_VERSION: u32 = 1;

/// Context source form matching DSH (`index.ts:235`).
pub const SOURCE_FORM: &str = "snapshot";

/// ECMAScript `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), exact upper bound for `refreshIntervalMs`
/// (`index.ts:162`).
pub const JS_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum prior durable reading text bytes accepted during projection fold (DoS cap).
pub const MAX_PRIOR_TEXT_BYTES: usize = 65_536;

/// User-facing `tmux-context` plugin configuration (`index.ts:33-42`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TmuxContextConfig {
    /// Minimum milliseconds between durable injections (`None` or `Some(0)` injects on every
    /// eligible change).
    pub refresh_interval_ms: Option<u64>,
}

/// Validated runtime configuration (`index.ts:160-169`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ResolvedTmuxContextConfig {
    /// Validated refresh interval (`None` or `Some(0)` disables interval throttling).
    pub refresh_interval_ms: Option<u64>,
}

/// Validate a `u64` refresh interval against `0..=JS_MAX_SAFE_INTEGER` (`index.ts:160-169`).
pub fn validate_refresh_interval_u64(refresh_interval_ms: u64) -> Result<u64, TmuxContextError> {
    let location =
        "harness-tmux-context::state::validate_refresh_interval_u64 (upstream: index.ts:160-169)";
    if refresh_interval_ms > JS_MAX_SAFE_INTEGER {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidConfig,
            "tmux-context: refreshIntervalMs must be a non-negative safe integer",
            format!("0..={JS_MAX_SAFE_INTEGER}"),
            format!("{refresh_interval_ms}"),
            location,
            "set refreshIntervalMs to a non-negative safe integer or omit it",
        ));
    }
    Ok(refresh_interval_ms)
}

/// Validate an `f64` refresh interval matching `Number.isSafeInteger(v) && v >= 0`
/// (`index.ts:160-169`, `tmux-context.spec.ts:476-487`).
pub fn validate_refresh_interval_f64(refresh_interval_ms: f64) -> Result<u64, TmuxContextError> {
    let location =
        "harness-tmux-context::state::validate_refresh_interval_f64 (upstream: index.ts:160-169)";
    if !refresh_interval_ms.is_finite()
        || refresh_interval_ms < 0.0
        || refresh_interval_ms.fract() != 0.0
        || refresh_interval_ms > (JS_MAX_SAFE_INTEGER as f64)
    {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidConfig,
            "tmux-context: refreshIntervalMs must be a non-negative safe integer",
            format!("non-negative safe integer in 0..={JS_MAX_SAFE_INTEGER}"),
            "invalid numeric refreshIntervalMs",
            location,
            "set refreshIntervalMs to a non-negative safe integer or omit it",
        ));
    }
    Ok(refresh_interval_ms as u64)
}

impl TmuxContextConfig {
    /// Parse a raw JSON/JS-style `f64` refresh interval fail-closed (`index.ts:160-169`).
    pub fn from_raw(refresh_interval_ms: Option<f64>) -> Result<Self, TmuxContextError> {
        let parsed = match refresh_interval_ms {
            None => None,
            Some(v) => Some(validate_refresh_interval_f64(v)?),
        };
        Ok(Self {
            refresh_interval_ms: parsed,
        })
    }

    /// Validate and resolve into [`ResolvedTmuxContextConfig`].
    pub fn resolve(&self) -> Result<ResolvedTmuxContextConfig, TmuxContextError> {
        let refresh_interval_ms = match self.refresh_interval_ms {
            None => None,
            Some(v) => Some(validate_refresh_interval_u64(v)?),
        };
        Ok(ResolvedTmuxContextConfig {
            refresh_interval_ms,
        })
    }
}

/// Durable projection state storing the last stable tmux state block and injection time
/// (`index.ts:171-174`).
///
/// Manual `Debug` redacts `state`.
#[derive(Clone, PartialEq, Eq)]
pub struct TmuxContextProjectionState {
    /// Stable state block (everything after the first `\n`, or `""` for single-line readings).
    pub state: String,
    /// Event timestamp in epoch milliseconds.
    pub time_ms: i64,
}

impl fmt::Debug for TmuxContextProjectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmuxContextProjectionState")
            .field("state_bytes", &self.state.len())
            .field("time_ms", &self.time_ms)
            .finish()
    }
}

/// Extract the stable state suffix after the volatile first line (`index.ts:199-200`,
/// `tmux-context.spec.ts:334-349`).
///
/// Single-line text (no `\n`) yields `""` so a subsequent real multi-line reading re-injects.
pub fn extract_stable_state(reading_text: &str) -> Result<String, TmuxContextError> {
    let location =
        "harness-tmux-context::state::extract_stable_state (upstream: index.ts:199-200)";
    if reading_text.len() > MAX_PRIOR_TEXT_BYTES {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "prior tmux-context reading exceeds MAX_PRIOR_TEXT_BYTES",
            format!("<= {MAX_PRIOR_TEXT_BYTES} bytes"),
            format!("{} bytes", reading_text.len()),
            location,
            "bound durable tmux-context reading size",
        ));
    }
    match reading_text.find('\n') {
        None => Ok(String::new()),
        Some(idx) => Ok(reading_text[idx + 1..].to_owned()),
    }
}

/// Closed set of session events folded by the `tmuxContext` projection (`index.ts:193-202`).
#[derive(Clone, PartialEq, Eq)]
pub enum TmuxContextEvent {
    /// `user/message` event; `first_text_block` is `Some` iff the first content block is text.
    UserMessage {
        time_ms: i64,
        is_tmux_context: bool,
        first_text_block: Option<String>,
    },
    /// Any other session event (no-op).
    Other,
}

impl fmt::Debug for TmuxContextEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserMessage {
                time_ms,
                is_tmux_context,
                first_text_block,
            } => f
                .debug_struct("UserMessage")
                .field("time_ms", time_ms)
                .field("is_tmux_context", is_tmux_context)
                .field(
                    "first_text_block_bytes",
                    &first_text_block.as_ref().map(String::len),
                )
                .finish(),
            Self::Other => f.write_str("Other"),
        }
    }
}

/// Fold one session event into the optional `tmuxContext` projection state (`index.ts:193-202`).
pub fn fold_tmux_projection(
    prior: Option<TmuxContextProjectionState>,
    event: &TmuxContextEvent,
) -> Result<Option<TmuxContextProjectionState>, TmuxContextError> {
    match event {
        TmuxContextEvent::UserMessage {
            time_ms,
            is_tmux_context: true,
            first_text_block: Some(text),
        } => {
            let state = extract_stable_state(text)?;
            Ok(Some(TmuxContextProjectionState {
                state,
                time_ms: *time_ms,
            }))
        }
        TmuxContextEvent::UserMessage { .. } | TmuxContextEvent::Other => Ok(prior),
    }
}

/// Pure pre-query gate mirroring `index.ts:212-222`: determines whether the host should execute the
/// tmux query command on this step.
pub fn should_query_tmux(
    config: &ResolvedTmuxContextConfig,
    decision_rejected: bool,
    aborted: bool,
    step: u64,
    has_shell: bool,
    previous: Option<&TmuxContextProjectionState>,
    now_ms: i64,
) -> bool {
    if decision_rejected || aborted || step != 1 || !has_shell {
        return false;
    }
    if let (Some(interval), Some(prev)) = (config.refresh_interval_ms, previous) {
        if interval > 0 && now_ms >= prev.time_ms {
            let elapsed = i128::from(now_ms) - i128::from(prev.time_ms);
            if elapsed < i128::from(interval) {
                return false;
            }
        }
    }
    true
}

/// One structured snapshot section recorded on the durable tmux-context source (`index.ts:235`).
///
/// Manual `Debug` redacts `text`.
#[derive(Clone, PartialEq, Eq)]
pub struct TmuxContextSection {
    /// Section producer name (`"tmux-context"`).
    pub name: &'static str,
    /// Full rendered reading text.
    pub text: String,
}

impl fmt::Debug for TmuxContextSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmuxContextSection")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Durable attribution source matching DSH (`index.ts:235`).
#[derive(Clone, PartialEq, Eq)]
pub struct TmuxContextSource {
    /// Producer kind (`"tmux-context"`).
    pub kind: &'static str,
    /// Context form (`"snapshot"`).
    pub form: &'static str,
    /// Snapshot sections.
    pub sections: Vec<TmuxContextSection>,
}

impl fmt::Debug for TmuxContextSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmuxContextSource")
            .field("kind", &self.kind)
            .field("form", &self.form)
            .field("sections_count", &self.sections.len())
            .finish()
    }
}

/// Rendered tmux-context user message and its durable source attribution (`index.ts:232-236`).
///
/// Manual `Debug` redacts `text`.
#[derive(Clone, PartialEq, Eq)]
pub struct TmuxContextMessage {
    /// Rendered reading text (note: upstream does not wrap tmux-context in `<system-reminder>`).
    pub text: String,
    /// Durable attribution metadata.
    pub source: TmuxContextSource,
}

impl fmt::Debug for TmuxContextMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmuxContextMessage")
            .field("text_bytes", &self.text.len())
            .field("source", &self.source)
            .finish()
    }
}

/// Build the durable `tmux-context` message if `location`'s stable state differs from `previous`
/// (`index.ts:225-238`).
pub fn render_if_changed(
    location: &TmuxLocation,
    turn: u64,
    previous: Option<&TmuxContextProjectionState>,
) -> Option<TmuxContextMessage> {
    let state = render_state(location);
    if let Some(prev) = previous {
        if prev.state == state {
            return None;
        }
    }
    let text = render_reading(location, turn);
    Some(TmuxContextMessage {
        text: text.clone(),
        source: TmuxContextSource {
            kind: PLUGIN_NAME,
            form: SOURCE_FORM,
            sections: vec![TmuxContextSection {
                name: PLUGIN_NAME,
                text,
            }],
        },
    })
}

/// End-to-end pure step-preparation helper taking an injected tmux query outcome (`exit_code`,
/// `stdout`), evaluating all gates, parsing output, and suppressing unchanged state
/// (`index.ts:212-238`).
#[allow(clippy::too_many_arguments)]
pub fn prepare_tmux_context_step(
    config: &ResolvedTmuxContextConfig,
    decision_rejected: bool,
    aborted: bool,
    turn: u64,
    step: u64,
    has_shell: bool,
    previous: Option<&TmuxContextProjectionState>,
    now_ms: i64,
    query_exit_code: i32,
    query_stdout: &str,
) -> Result<Option<TmuxContextMessage>, TmuxContextError> {
    if !should_query_tmux(
        config,
        decision_rejected,
        aborted,
        step,
        has_shell,
        previous,
        now_ms,
    ) {
        return Ok(None);
    }
    let Some(location) = parse_tmux_output(query_exit_code, query_stdout)? else {
        return Ok(None);
    };
    Ok(render_if_changed(&location, turn, previous))
}
