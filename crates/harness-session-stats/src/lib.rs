//! `harness-session-stats` — Pure-`std` DeepSeek `sessionStats` projection fold:
//! whole-log turn/step counts and LLM/tool/first-token/decode wall times.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session/session-stats/src/types.ts:22-39`
//!     (`SessionStatsProjection` eight fields)
//!   - `upstream/dsh/packages/session/session-stats/src/projection.ts:94-194`
//!     (`sessionStatsProjectionDefinition`: key/stateVersion/init/apply/wire view)
//!   - `upstream/dsh/packages/session/session-stats/src/projection.ts:87-91`
//!     (`usageOutputTokens` finite/non-negative guard)
//!   - `upstream/dsh/packages/session/session-stats/src/index.ts:18-30`
//!     (plugin name/inject; Cordis registration is host wiring, deferred)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero IO;
//!     event times and first-token facts are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (saturating checked arithmetic,
//!     pending-call and call-id caps, zero panics on public APIs)
//! - **Known differences** (`docs/tasks/M2-batch25.yaml`): upstream counts are JS
//!   `number`s; here totals are `u64` milliseconds/tokens with saturating adds and
//!   `saturating_sub` durations (upstream `Math.max(0, …)`). The upstream
//!   `assistantStreamFirstTokenTime(stream)` scan is caller-injected as
//!   `first_token_time`. `apply` returns whether state changed (upstream returns
//!   the same reference for uninteresting events, `projection.ts:112`).
//!   Pending tool calls are capped ([`MAX_PENDING_CALLS`], call-id byte cap) per
//!   Bar v2; upstream relies on `turn/end` cleanup only (`projection.ts:171-175`).
//! - Authored by Muse under the batch25 quota-degradation rule (agy quota
//!   exhausted, resets ~1h; see `docs/tasks/M2-batch25.yaml` review_record).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt;

use harness_caps::Cap;

/// Cordis plugin name (`index.ts:18`).
pub const PLUGIN_NAME: &str = "session-stats";
/// Services used by the plugin (`index.ts:20`).
pub const INJECT_SERVICES: &[&str] = &["sessionProjections"];
/// Projection key (`projection.ts:95`).
pub const PROJECTION_KEY: &str = "sessionStats";
/// Projection state version (`projection.ts:96`).
pub const STATE_VERSION: u32 = 1;
/// Bar v2 cap on unmatched tool calls retained in fold state.
pub const MAX_PENDING_CALLS: usize = 4096;
/// Bar v2 cap on a tool call-id's byte length; longer ids are ignored.
pub const MAX_CALL_ID_BYTES: usize = 256;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Whole-log conversation figures (`types.ts:22-39`); every field is 0 until
/// its first contributing event lands.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStatsProjection {
    /// Distinct turns carrying at least one closed step (`step/end`).
    pub turns: u64,
    /// Closed steps (`step/end` events), completed/failed/cancelled alike.
    pub steps: u64,
    /// Summed model wall time (`step/start` → `assistant/message`), ms.
    pub llm_ms: u64,
    /// Summed tool wall time over callId-matched `tool/call` → `tool/result`, ms.
    pub tool_ms: u64,
    /// Summed first-token latency over `ttft_steps`, ms.
    pub ttft_ms: u64,
    /// Steps carrying a recorded first token.
    pub ttft_steps: u64,
    /// Summed decode wall time over usage-reporting steps, ms.
    pub decode_ms: u64,
    /// Summed provider output tokens over the same decode-timed steps.
    pub decode_tokens: u64,
}

/// One fold input event, distilled from the session log by the caller.
/// Times are epoch milliseconds injected by the caller (zero clock IO).
#[derive(Clone, PartialEq, Eq)]
pub enum StatsEvent {
    /// `step/start` (`projection.ts:114-118`).
    StepStart { turn: u64, step: u64, time: u64 },
    /// `assistant/attempt` with caller-scanned first-token time (`projection.ts:119-125`).
    AssistantAttempt {
        turn: u64,
        step: u64,
        first_token_time: Option<u64>,
    },
    /// `assistant/message` (`projection.ts:126-147`).
    AssistantMessage {
        turn: u64,
        step: u64,
        time: u64,
        first_token_time: Option<u64>,
        output_tokens: Option<u64>,
    },
    /// `tool/call` (`projection.ts:148-149`).
    ToolCall { call_id: String, time: u64 },
    /// `tool/result` matched by callId (`projection.ts:150-162`).
    ToolResult { call_id: String, time: u64 },
    /// `step/end` (`projection.ts:163-170`).
    StepEnd { turn: u64 },
    /// `turn/end`: drop unmatched pending calls (`projection.ts:171-175`).
    TurnEnd,
    /// Any other event: state unchanged (`projection.ts:176-177`).
    Other,
}

impl fmt::Debug for StatsEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Call ids are provider-minted identifiers; log length only.
        match self {
            Self::ToolCall { call_id, time } => f
                .debug_struct("ToolCall")
                .field("call_id_len", &call_id.len())
                .field("time", time)
                .finish(),
            Self::ToolResult { call_id, time } => f
                .debug_struct("ToolResult")
                .field("call_id_len", &call_id.len())
                .field("time", time)
                .finish(),
            other => write!(f, "StatsEvent({})", other.kind()),
        }
    }
}

impl StatsEvent {
    fn kind(&self) -> &'static str {
        match self {
            Self::StepStart { .. } => "step/start",
            Self::AssistantAttempt { .. } => "assistant/attempt",
            Self::AssistantMessage { .. } => "assistant/message",
            Self::ToolCall { .. } => "tool/call",
            Self::ToolResult { .. } => "tool/result",
            Self::StepEnd { .. } => "step/end",
            Self::TurnEnd => "turn/end",
            Self::Other => "other",
        }
    }
}

/// Read the provider-reported completion token count (`projection.ts:87-91`):
/// finite and non-negative, else `None`. Fractional counts floor toward zero;
/// counts above `u64::MAX` saturate (Bar v2, no panic).
pub fn usage_output_tokens(value: Option<f64>) -> Option<u64> {
    let value = value?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    // `as` on a finite non-negative f64 saturates in Rust; documented per A2.
    Some(value as u64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenStep {
    turn: u64,
    step: u64,
    start_time: u64,
    first_token_time: Option<u64>,
}

/// Fold state: totals plus in-flight boundaries (`projection.ts:45-52`).
#[derive(Clone, Default)]
pub struct SessionStatsState {
    totals: SessionStatsProjection,
    last_turn: Option<u64>,
    open_step: Option<OpenStep>,
    pending_calls: HashMap<String, u64>,
}

impl fmt::Debug for SessionStatsState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionStatsState")
            .field("totals", &self.totals)
            .field("last_turn", &self.last_turn)
            .field("open_step", &self.open_step)
            .field("pending_calls", &self.pending_calls.len())
            .finish()
    }
}

impl SessionStatsState {
    /// Initial fold state (`projection.ts:98-110`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Wire view: exactly the eight totals (`projection.ts:180-193`).
    pub fn view(&self) -> SessionStatsProjection {
        self.totals
    }

    /// Unmatched pending tool calls currently retained.
    pub fn pending_calls(&self) -> usize {
        self.pending_calls.len()
    }

    /// Fold one event; returns `true` iff state changed (the upstream
    /// same-reference gate, `projection.ts:112`).
    pub fn apply(&mut self, event: &StatsEvent) -> bool {
        match event {
            StatsEvent::StepStart { turn, step, time } => {
                self.open_step = Some(OpenStep {
                    turn: *turn,
                    step: *step,
                    start_time: *time,
                    first_token_time: None,
                });
                true
            }
            StatsEvent::AssistantAttempt {
                turn,
                step,
                first_token_time,
            } => {
                let Some(open) = self.open_step.as_mut() else {
                    return false;
                };
                if open.turn != *turn || open.step != *step {
                    return false;
                }
                // The first non-empty delta survives an in-step retry.
                if open.first_token_time.is_some() || first_token_time.is_none() {
                    return false;
                }
                open.first_token_time = *first_token_time;
                true
            }
            StatsEvent::AssistantMessage {
                turn,
                step,
                time,
                first_token_time,
                output_tokens,
            } => {
                let Some(open) = self.open_step else {
                    return false;
                };
                if open.turn != *turn || open.step != *step {
                    return false;
                }
                let first_token = open.first_token_time.or(*first_token_time);
                // One assembled message per step: closing the boundary means a
                // defensive duplicate cannot accrue twice.
                self.open_step = None;
                self.totals.llm_ms = self
                    .totals
                    .llm_ms
                    .saturating_add(time.saturating_sub(open.start_time));
                if let Some(first) = first_token {
                    self.totals.ttft_ms = self
                        .totals
                        .ttft_ms
                        .saturating_add(first.saturating_sub(open.start_time));
                    self.totals.ttft_steps = self.totals.ttft_steps.saturating_add(1);
                    if let Some(tokens) = output_tokens {
                        self.totals.decode_ms = self
                            .totals
                            .decode_ms
                            .saturating_add(time.saturating_sub(first));
                        self.totals.decode_tokens =
                            self.totals.decode_tokens.saturating_add(*tokens);
                    }
                }
                true
            }
            StatsEvent::ToolCall { call_id, time } => {
                if call_id.is_empty() || call_id.len() > MAX_CALL_ID_BYTES {
                    return false;
                }
                if !self.pending_calls.contains_key(call_id)
                    && self.pending_calls.len() >= MAX_PENDING_CALLS
                {
                    return false;
                }
                self.pending_calls.insert(call_id.clone(), *time);
                true
            }
            StatsEvent::ToolResult { call_id, time } => {
                // Own-key check upstream (`projection.ts:155-157`): an unmatched
                // result (incl. prototype names like "constructor") is ignored;
                // a HashMap lookup has no prototype chain to poison.
                let Some(dispatched) = self.pending_calls.remove(call_id) else {
                    return false;
                };
                self.totals.tool_ms = self
                    .totals
                    .tool_ms
                    .saturating_add(time.saturating_sub(dispatched));
                true
            }
            StatsEvent::StepEnd { turn } => {
                if self.last_turn != Some(*turn) {
                    self.totals.turns = self.totals.turns.saturating_add(1);
                }
                self.totals.steps = self.totals.steps.saturating_add(1);
                self.last_turn = Some(*turn);
                self.open_step = None;
                true
            }
            StatsEvent::TurnEnd => {
                if self.pending_calls.is_empty() {
                    false
                } else {
                    self.pending_calls.clear();
                    true
                }
            }
            StatsEvent::Other => false,
        }
    }
}

/// Fold a whole event slice from the initial state.
pub fn fold_session_stats(events: &[StatsEvent]) -> SessionStatsProjection {
    let mut state = SessionStatsState::new();
    for event in events {
        state.apply(event);
    }
    state.view()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_uninteresting_events_stay_zero() {
        assert_eq!(fold_session_stats(&[]), SessionStatsProjection::default());
        let mut s = SessionStatsState::new();
        assert!(!s.apply(&StatsEvent::Other));
        assert!(!s.apply(&StatsEvent::TurnEnd));
        assert_eq!(declared_caps().len(), 0);
        assert_eq!(PROJECTION_KEY, "sessionStats");
        assert_eq!(STATE_VERSION, 1);
    }

    #[test]
    fn full_step_accrues_llm_ttft_decode_and_tool_time() {
        let view = fold_session_stats(&[
            StatsEvent::StepStart { turn: 1, step: 1, time: 1000 },
            StatsEvent::AssistantAttempt {
                turn: 1,
                step: 1,
                first_token_time: Some(1200),
            },
            // Retry attempt must not overwrite the first token.
            StatsEvent::AssistantAttempt {
                turn: 1,
                step: 1,
                first_token_time: Some(1500),
            },
            StatsEvent::AssistantMessage {
                turn: 1,
                step: 1,
                time: 2000,
                first_token_time: None,
                output_tokens: Some(50),
            },
            // Defensive duplicate message accrues nothing.
            StatsEvent::AssistantMessage {
                turn: 1,
                step: 1,
                time: 3000,
                first_token_time: None,
                output_tokens: Some(50),
            },
            StatsEvent::ToolCall { call_id: "c1".into(), time: 2100 },
            StatsEvent::ToolResult { call_id: "c1".into(), time: 2600 },
            StatsEvent::StepEnd { turn: 1 },
            StatsEvent::StepStart { turn: 1, step: 2, time: 3000 },
            StatsEvent::StepEnd { turn: 1 },
            StatsEvent::StepEnd { turn: 2 },
        ]);
        assert_eq!(view.turns, 2);
        assert_eq!(view.steps, 3);
        assert_eq!(view.llm_ms, 1000);
        assert_eq!(view.ttft_ms, 200);
        assert_eq!(view.ttft_steps, 1);
        assert_eq!(view.decode_ms, 800);
        assert_eq!(view.decode_tokens, 50);
        assert_eq!(view.tool_ms, 500);
    }

    #[test]
    fn unmatched_and_prototype_call_ids_are_ignored() {
        let mut s = SessionStatsState::new();
        assert!(!s.apply(&StatsEvent::ToolResult {
            call_id: "constructor".into(),
            time: 10
        }));
        assert!(s.apply(&StatsEvent::ToolCall {
            call_id: "constructor".into(),
            time: 10
        }));
        assert!(s.apply(&StatsEvent::ToolResult {
            call_id: "constructor".into(),
            time: 40
        }));
        assert_eq!(s.view().tool_ms, 30);
        // Leftover pending calls drop at turn/end.
        assert!(s.apply(&StatsEvent::ToolCall {
            call_id: "x".into(),
            time: 50
        }));
        assert!(s.apply(&StatsEvent::TurnEnd));
        assert_eq!(s.pending_calls(), 0);
    }

    #[test]
    fn backwards_times_and_overflow_saturate_without_panic() {
        let view = fold_session_stats(&[
            StatsEvent::StepStart { turn: 0, step: 0, time: u64::MAX },
            StatsEvent::AssistantMessage {
                turn: 0,
                step: 0,
                time: 0,
                first_token_time: Some(0),
                output_tokens: Some(u64::MAX),
            },
            StatsEvent::StepEnd { turn: 0 },
        ]);
        assert_eq!(view.llm_ms, 0);
        assert_eq!(view.decode_tokens, u64::MAX);
        assert_eq!(usage_output_tokens(None), None);
        assert_eq!(usage_output_tokens(Some(f64::NAN)), None);
        assert_eq!(usage_output_tokens(Some(-1.0)), None);
        assert_eq!(usage_output_tokens(Some(12.9)), Some(12));
        assert_eq!(usage_output_tokens(Some(1e30)), Some(u64::MAX));
    }

    #[test]
    fn pending_call_caps_are_fail_closed() {
        let mut s = SessionStatsState::new();
        assert!(!s.apply(&StatsEvent::ToolCall {
            call_id: String::new(),
            time: 0
        }));
        assert!(!s.apply(&StatsEvent::ToolCall {
            call_id: "a".repeat(MAX_CALL_ID_BYTES + 1),
            time: 0
        }));
        for i in 0..MAX_PENDING_CALLS {
            assert!(s.apply(&StatsEvent::ToolCall {
                call_id: format!("c{i}"),
                time: 0
            }));
        }
        assert!(!s.apply(&StatsEvent::ToolCall {
            call_id: "overflow".into(),
            time: 0
        }));
        assert_eq!(s.pending_calls(), MAX_PENDING_CALLS);
        // Debug never leaks call ids.
        let dbg = format!("{:?}", StatsEvent::ToolCall { call_id: "secret-id".into(), time: 1 });
        assert!(!dbg.contains("secret-id"));
    }
}
