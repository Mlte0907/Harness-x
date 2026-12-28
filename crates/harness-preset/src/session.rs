//! Session projections for `agentPreset` and `agentPresetSelectable`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/session.ts:10-62`
//!     (`agent-preset/selected` event, `agentPresetProjectionDefinition`,
//!     `agentPresetCommitmentSchema`, `agentPresetSelectableProjectionDefinition`,
//!     `turn/start` commitment lock)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/types.ts:75-97`
//!     (`SessionProjectionMap` keys `agentPreset` / `agentPresetSelectable`,
//!     Cordis event `agent-preset/selected`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed three-state `AgentPresetCommitment` enum)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 event count and id byte caps, zero panics)

use std::fmt;
use std::str::FromStr;

use crate::display::MAX_PRESET_ID_BYTES;
use crate::{check_bytes, check_count, PresetError, PresetErrorCode};

/// Session event type emitted when a session records a preset choice
/// (`agent-preset-registry/src/session.ts:20`, `types.ts:95`).
pub const EVENT_AGENT_PRESET_SELECTED: &str = "agent-preset/selected";

/// Session event type that locks a recorded preset (`agent-preset-registry/src/session.ts:57`).
pub const EVENT_TURN_START: &str = "turn/start";

/// Projection key for the current session preset (`agent-preset-registry/src/session.ts:27`).
pub const AGENT_PRESET_PROJECTION_KEY: &str = "agentPreset";

/// Projection state version for `agentPreset` (`agent-preset-registry/src/session.ts:33`).
pub const AGENT_PRESET_STATE_VERSION: u32 = 1;

/// Projection key for whether the session preset can still change
/// (`agent-preset-registry/src/session.ts:50`).
pub const AGENT_PRESET_SELECTABLE_PROJECTION_KEY: &str = "agentPresetSelectable";

/// Projection state version for `agentPresetSelectable`
/// (`agent-preset-registry/src/session.ts:60`).
pub const AGENT_PRESET_SELECTABLE_STATE_VERSION: u32 = 1;

/// Bar v2 cap on events folded in one slice projection call.
pub const MAX_SESSION_EVENTS: usize = 65_536;

/// Frozen session header subset read by the preset projections
/// (`agent-preset-registry/src/session.ts:29,52`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SessionHeaderPreset {
    /// Starting preset id recorded in the session header, if any.
    pub agent_preset: Option<String>,
}

impl SessionHeaderPreset {
    /// Construct a header with no initial preset.
    pub fn none() -> Self {
        Self { agent_preset: None }
    }

    /// Construct a header with an initial preset id.
    pub fn some(agent_preset: impl Into<String>) -> Self {
        Self {
            agent_preset: Some(agent_preset.into()),
        }
    }
}

impl fmt::Debug for SessionHeaderPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionHeaderPreset")
            .field("agent_preset_len", &self.agent_preset.as_ref().map(String::len))
            .finish()
    }
}

/// Session log event subset consumed by the preset projections
/// (`agent-preset-registry/src/session.ts:30-31,53-58`).
#[derive(Clone, PartialEq, Eq)]
pub enum SessionPresetEvent {
    /// `agent-preset/selected` carrying the newly recorded preset id.
    AgentPresetSelected {
        /// Selected preset id.
        agent_preset: String,
    },
    /// `turn/start` marking the start of an agent turn.
    TurnStart,
    /// Any other session event ignored by both preset projections.
    Other {
        /// Event type tag (kept bounded/redacted in `Debug`).
        event_type: String,
    },
}

impl SessionPresetEvent {
    /// Construct an `agent-preset/selected` event.
    pub fn selected(agent_preset: impl Into<String>) -> Self {
        Self::AgentPresetSelected {
            agent_preset: agent_preset.into(),
        }
    }

    /// Construct a `turn/start` event.
    pub const fn turn_start() -> Self {
        Self::TurnStart
    }

    /// Construct an unrelated session event.
    pub fn other(event_type: impl Into<String>) -> Self {
        Self::Other {
            event_type: event_type.into(),
        }
    }

    /// Wire event type string for this event.
    pub fn event_type(&self) -> &str {
        match self {
            Self::AgentPresetSelected { .. } => EVENT_AGENT_PRESET_SELECTED,
            Self::TurnStart => EVENT_TURN_START,
            Self::Other { event_type } => event_type.as_str(),
        }
    }
}

impl fmt::Debug for SessionPresetEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentPresetSelected { agent_preset } => f
                .debug_struct("SessionPresetEvent::AgentPresetSelected")
                .field("agent_preset_len", &agent_preset.len())
                .finish(),
            Self::TurnStart => f.write_str("SessionPresetEvent::TurnStart"),
            Self::Other { event_type } => f
                .debug_struct("SessionPresetEvent::Other")
                .field("event_type_len", &event_type.len())
                .finish(),
        }
    }
}

/// How far a session's log has committed to a preset
/// (`agent-preset-registry/src/session.ts:41`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AgentPresetCommitment {
    /// No preset recorded in the header or log yet.
    Unrecorded,
    /// A preset is recorded, but no turn has started under it yet.
    Recorded,
    /// Terminal state: a turn started under a recorded preset, locking selection.
    Started,
}

impl AgentPresetCommitment {
    /// All three commitment states in upstream schema order (`session.ts:41`).
    pub const ALL: [Self; 3] = [Self::Unrecorded, Self::Recorded, Self::Started];

    /// Upstream wire state string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unrecorded => "unrecorded",
            Self::Recorded => "recorded",
            Self::Started => "started",
        }
    }

    /// Parse an upstream commitment state string.
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "unrecorded" => Self::Unrecorded,
            "recorded" => Self::Recorded,
            "started" => Self::Started,
            _ => return None,
        })
    }

    /// Wire view projection: `state !== 'started'` (`session.ts:59`).
    pub const fn is_selectable(self) -> bool {
        !matches!(self, Self::Started)
    }
}

impl fmt::Display for AgentPresetCommitment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AgentPresetCommitment {
    type Err = PresetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            PresetError::new(
                PresetErrorCode::InvalidVocabulary,
                "one of unrecorded | recorded | started",
                format!("value_len={}", s.len()),
                "harness-preset::session::AgentPresetCommitment::from_str (session.ts:41)",
            )
        })
    }
}

/// Initialize the `agentPreset` projection from the session header
/// (`agent-preset-registry/src/session.ts:29`: `header.agentPreset ?? null`).
pub fn init_agent_preset(header: &SessionHeaderPreset) -> Result<Option<String>, PresetError> {
    const LOC: &str = "harness-preset::session::init_agent_preset (session.ts:29)";
    if let Some(id) = &header.agent_preset {
        check_bytes("agent_preset", id.len(), MAX_PRESET_ID_BYTES, LOC)?;
    }
    Ok(header.agent_preset.clone())
}

/// Advance the `agentPreset` projection by one session event
/// (`agent-preset-registry/src/session.ts:30-31`).
pub fn apply_agent_preset(
    state: Option<String>,
    event: &SessionPresetEvent,
) -> Result<Option<String>, PresetError> {
    const LOC: &str = "harness-preset::session::apply_agent_preset (session.ts:30-31)";
    if let Some(existing) = &state {
        check_bytes("agent_preset_state", existing.len(), MAX_PRESET_ID_BYTES, LOC)?;
    }
    match event {
        SessionPresetEvent::AgentPresetSelected { agent_preset } => {
            check_bytes("agent_preset", agent_preset.len(), MAX_PRESET_ID_BYTES, LOC)?;
            Ok(Some(agent_preset.clone()))
        }
        SessionPresetEvent::TurnStart | SessionPresetEvent::Other { .. } => Ok(state),
    }
}

/// Fold a bounded slice of session events into the `agentPreset` projection state
/// (`agent-preset-registry/src/session.ts:26-34`).
pub fn fold_agent_preset(
    header: &SessionHeaderPreset,
    events: &[SessionPresetEvent],
) -> Result<Option<String>, PresetError> {
    const LOC: &str = "harness-preset::session::fold_agent_preset (session.ts:26-34)";
    check_count("session_events", events.len(), MAX_SESSION_EVENTS, LOC)?;
    let mut state = init_agent_preset(header)?;
    for event in events {
        state = apply_agent_preset(state, event)?;
    }
    Ok(state)
}

/// Wire view for `agentPreset` (`agent-preset-registry/src/session.ts:32`: identity).
pub fn agent_preset_view(state: &Option<String>) -> Option<&str> {
    state.as_deref()
}

/// Initialize the `agentPresetSelectable` projection from the session header
/// (`agent-preset-registry/src/session.ts:52`: `header.agentPreset === undefined ? 'unrecorded' : 'recorded'`).
pub fn init_agent_preset_selectable(
    header: &SessionHeaderPreset,
) -> Result<AgentPresetCommitment, PresetError> {
    const LOC: &str = "harness-preset::session::init_agent_preset_selectable (session.ts:52)";
    if let Some(id) = &header.agent_preset {
        check_bytes("agent_preset", id.len(), MAX_PRESET_ID_BYTES, LOC)?;
        Ok(AgentPresetCommitment::Recorded)
    } else {
        Ok(AgentPresetCommitment::Unrecorded)
    }
}

/// Advance the `agentPresetSelectable` commitment state by one session event
/// (`agent-preset-registry/src/session.ts:53-58`).
///
/// - `Started` is terminal and stays `Started` regardless of later events.
/// - `agent-preset/selected` moves `Unrecorded` or `Recorded` to `Recorded`.
/// - `turn/start` moves `Recorded` to `Started`, while `Unrecorded` remains `Unrecorded`.
pub fn apply_agent_preset_selectable(
    state: AgentPresetCommitment,
    event: &SessionPresetEvent,
) -> Result<AgentPresetCommitment, PresetError> {
    const LOC: &str = "harness-preset::session::apply_agent_preset_selectable (session.ts:53-58)";
    if let SessionPresetEvent::AgentPresetSelected { agent_preset } = event {
        check_bytes("agent_preset", agent_preset.len(), MAX_PRESET_ID_BYTES, LOC)?;
    }
    if state == AgentPresetCommitment::Started {
        return Ok(AgentPresetCommitment::Started);
    }
    match event {
        SessionPresetEvent::AgentPresetSelected { .. } => Ok(AgentPresetCommitment::Recorded),
        SessionPresetEvent::TurnStart if state == AgentPresetCommitment::Recorded => {
            Ok(AgentPresetCommitment::Started)
        }
        SessionPresetEvent::TurnStart | SessionPresetEvent::Other { .. } => Ok(state),
    }
}

/// Fold a bounded slice of session events into the `agentPresetSelectable` commitment state
/// (`agent-preset-registry/src/session.ts:49-61`).
pub fn fold_agent_preset_selectable(
    header: &SessionHeaderPreset,
    events: &[SessionPresetEvent],
) -> Result<AgentPresetCommitment, PresetError> {
    const LOC: &str = "harness-preset::session::fold_agent_preset_selectable (session.ts:49-61)";
    check_count("session_events", events.len(), MAX_SESSION_EVENTS, LOC)?;
    let mut state = init_agent_preset_selectable(header)?;
    for event in events {
        state = apply_agent_preset_selectable(state, event)?;
    }
    Ok(state)
}

/// Wire view for `agentPresetSelectable` (`agent-preset-registry/src/session.ts:59`: `state !== 'started'`).
pub const fn agent_preset_selectable_view(state: AgentPresetCommitment) -> bool {
    state.is_selectable()
}
