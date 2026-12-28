//! Pure session projection fold and model-facing status notice builder for action cards.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:1-131`
//!     (`fieldsSchema`, `cardFieldsSchema`, `decisionSchema`, `ActionCardState`, `cardFieldsOf`,
//!     `decided`, `actionCardProjection`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:166-184`
//!     (`agent/pre-step` status notice formatting and guidance deduplication)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/action-cards/tests/projection.spec.ts:70-182`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/status.spec.ts:18-40`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/__snapshots__/status.spec.ts.snap`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed `SessionOrigin`, `AssistantContentBlock`,
//!     `ActionCardProjectionEvent`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts text blocks, proposals, decisions, guidance, and
//!     formatted status notices)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use harness_types::json_escape;

use crate::error::{ActionCardError, ActionCardErrorCode};
use crate::fence::action_card_fences;
use crate::json::{parse_json, push_checked, write_value, JsonValue, MAX_JSON_BYTES};
use crate::types::{
    ActionCardDecision, ActionCardFields, ActionCardId, ActionCardProposal, ActionCardView,
    LEGACY_PLUGIN_RECORD_TYPE, MAX_ACTION_NAME_BYTES, MAX_BRIEF_BYTES, MAX_CARDS_PER_SESSION,
    MAX_PHASE_BYTES, MAX_TITLE_BYTES, STATUS_CLOSING, STATUS_PREAMBLE,
};

/// Origin of a Session header for card admission (`projection.ts:100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionOrigin {
    /// Interactive root Session (may offer action cards).
    Root,
    /// Subagent Session (answers never offer action cards).
    Subagent,
}

/// Content block inside an `assistant/message` event (`projection.ts:74-82`).
#[derive(Clone, PartialEq, Eq)]
pub enum AssistantContentBlock {
    /// Visible answer text block (scanned for `action-card` fences).
    Text(String),
    /// Reasoning block (never scanned for `action-card` fences).
    Reasoning(String),
    /// Any other non-text block (ignored).
    Other,
}

impl fmt::Debug for AssistantContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(t) => write!(f, "AssistantContentBlock::Text(<{} bytes>)", t.len()),
            Self::Reasoning(t) => write!(f, "AssistantContentBlock::Reasoning(<{} bytes>)", t.len()),
            Self::Other => f.write_str("AssistantContentBlock::Other"),
        }
    }
}

/// Pure Session event slice consumed by [`ActionCardProjection::apply`] (`projection.ts:102-127`).
#[derive(Clone, PartialEq)]
pub enum ActionCardProjectionEvent {
    /// `user/message` event; `action_cards_through` is `Some(through)` when `source.kind == 'action-cards'`.
    UserMessage {
        /// Event sequence number.
        seq: u64,
        /// `source.through` when the message is an action-cards status notice.
        action_cards_through: Option<u64>,
    },
    /// `assistant/message` event.
    AssistantMessage {
        /// Event sequence number.
        seq: u64,
        /// Turn number.
        turn: u64,
        /// Assistant message id (becomes `ActionCardId`).
        message_id: String,
        /// True when the answer was interrupted (`projection.ts:112`).
        interrupted: bool,
        /// Ordered content blocks of the assistant message.
        content: Vec<AssistantContentBlock>,
    },
    /// `action-cards/decision` event carrying raw JSON decision data.
    Decision {
        /// Event sequence number.
        seq: u64,
        /// Raw JSON payload validated by [`parse_decision`].
        raw: JsonValue,
    },
    /// Legacy `plugin:action-cards/decision` record (`projection.ts:123-124`).
    LegacyPluginRecord {
        /// Event sequence number.
        seq: u64,
        /// Plugin record type name.
        record_type: String,
        /// Raw JSON payload validated by [`parse_decision`].
        raw: JsonValue,
    },
    /// Any unrelated Session event.
    Other {
        /// Event sequence number.
        seq: u64,
    },
}

impl ActionCardProjectionEvent {
    /// Event sequence number.
    pub const fn seq(&self) -> u64 {
        match self {
            Self::UserMessage { seq, .. }
            | Self::AssistantMessage { seq, .. }
            | Self::Decision { seq, .. }
            | Self::LegacyPluginRecord { seq, .. }
            | Self::Other { seq } => *seq,
        }
    }
}

impl fmt::Debug for ActionCardProjectionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UserMessage {
                seq,
                action_cards_through,
            } => f
                .debug_struct("ActionCardProjectionEvent::UserMessage")
                .field("seq", seq)
                .field("action_cards_through", action_cards_through)
                .finish(),
            Self::AssistantMessage {
                seq,
                turn,
                message_id,
                interrupted,
                content,
            } => f
                .debug_struct("ActionCardProjectionEvent::AssistantMessage")
                .field("seq", seq)
                .field("turn", turn)
                .field("message_id_bytes", &message_id.len())
                .field("interrupted", interrupted)
                .field("content_len", &content.len())
                .finish(),
            Self::Decision { seq, raw } => f
                .debug_struct("ActionCardProjectionEvent::Decision")
                .field("seq", seq)
                .field("raw", raw)
                .finish(),
            Self::LegacyPluginRecord {
                seq,
                record_type,
                raw,
            } => f
                .debug_struct("ActionCardProjectionEvent::LegacyPluginRecord")
                .field("seq", seq)
                .field("record_type", record_type)
                .field("raw", raw)
                .finish(),
            Self::Other { seq } => f
                .debug_struct("ActionCardProjectionEvent::Other")
                .field("seq", seq)
                .finish(),
        }
    }
}

/// Validated fields extracted from one `action-card` fenced JSON block (`projection.ts:15-20`).
#[derive(Clone, PartialEq)]
pub struct ParsedCardFields {
    /// Action kind name (`min(1)`).
    pub action: String,
    /// Trimmed non-empty card title.
    pub title: String,
    /// Trimmed non-empty card brief.
    pub brief: String,
    /// JSON object of kind-defined details.
    pub details: ActionCardFields,
}

impl fmt::Debug for ParsedCardFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedCardFields")
            .field("action", &self.action)
            .field("title_bytes", &self.title.len())
            .field("brief_bytes", &self.brief.len())
            .field("details", &self.details)
            .finish()
    }
}

/// Parse and validate one `action-card` block's JSON fields (`projection.ts:15-20, 68-71`).
///
/// Returns `None` on malformed JSON, exceeded bounds, blank trimmed title/brief, or non-object
/// `details` (matching upstream: malformed model JSON creates no card).
pub fn parse_card_fields(json_text: &str) -> Option<ParsedCardFields> {
    let parsed = parse_json(json_text).ok()?;
    let obj = parsed.as_object()?;
    let action = obj.get("action")?.as_str()?;
    if action.is_empty() || action.len() > MAX_ACTION_NAME_BYTES {
        return None;
    }
    let title = obj.get("title")?.as_str()?.trim();
    if title.is_empty() || title.len() > MAX_TITLE_BYTES {
        return None;
    }
    let brief = obj.get("brief")?.as_str()?.trim();
    if brief.is_empty() || brief.len() > MAX_BRIEF_BYTES {
        return None;
    }
    let details_map = obj.get("details")?.as_object()?;
    Some(ParsedCardFields {
        action: action.to_owned(),
        title: title.to_owned(),
        brief: brief.to_owned(),
        details: ActionCardFields::from_map(details_map.clone()),
    })
}

/// Validate a raw JSON decision payload against `decisionSchema.strict()` (`projection.ts:33-38`).
///
/// Rejects unknown keys, empty strings, oversized fields, or non-object `data` by returning `None`.
pub fn parse_decision(raw: &JsonValue) -> Option<ActionCardDecision> {
    let obj = raw.as_object()?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "cardId" | "action" | "phase" | "data") {
            return None;
        }
    }
    let card_id = ActionCardId::new(obj.get("cardId")?.as_str()?).ok()?;
    let action = obj.get("action")?.as_str()?;
    if action.is_empty() || action.len() > MAX_ACTION_NAME_BYTES {
        return None;
    }
    let phase = obj.get("phase")?.as_str()?;
    if phase.is_empty() || phase.len() > MAX_PHASE_BYTES {
        return None;
    }
    let data = match obj.get("data") {
        None => None,
        Some(v) => Some(ActionCardFields::from_map(v.as_object()?.clone())),
    };
    Some(ActionCardDecision {
        card_id,
        action: action.to_owned(),
        phase: phase.to_owned(),
        data,
    })
}

/// Extract fields of the first valid `action-card` block in an answer's text blocks
/// (`projection.ts:74-82`).
pub fn card_fields_of(content: &[AssistantContentBlock]) -> Option<ParsedCardFields> {
    for block in content {
        let AssistantContentBlock::Text(text) = block else {
            continue;
        };
        let Ok(fences) = action_card_fences(text) else {
            continue;
        };
        for fence in fences {
            if let Some(fields) = parse_card_fields(&fence) {
                return Some(fields);
            }
        }
    }
    None
}

/// Full-Session projection fold state (`projection.ts:45-58`).
#[derive(Clone, PartialEq)]
pub struct ActionCardState {
    /// Fork-inherited prefix length; events with `seq < inherited_event_count` are ignored.
    pub inherited_event_count: u64,
    /// `false` in a subagent Session (answers never offer cards).
    pub offers: bool,
    /// Proposals and decisions exposed on the client wire.
    pub view: ActionCardView,
    /// Turn of the latest admitted proposal; later answers in the same turn create no card.
    pub admitted_turn: Option<u64>,
    /// Decisions not yet reported to the model, mapping `card_id -> event seq`.
    pub pending_status: BTreeMap<String, u64>,
}

impl fmt::Debug for ActionCardState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardState")
            .field("inherited_event_count", &self.inherited_event_count)
            .field("offers", &self.offers)
            .field("view", &self.view)
            .field("admitted_turn", &self.admitted_turn)
            .field("pending_status_len", &self.pending_status.len())
            .finish()
    }
}

/// Pure Session projection fold for action cards (`projection.ts:97-131`).
pub struct ActionCardProjection;

impl ActionCardProjection {
    /// Initialize projection state from Session origin and fork-inherited prefix length
    /// (`projection.ts:99-101`).
    pub fn init(origin: SessionOrigin, inherited_event_count: u64) -> ActionCardState {
        ActionCardState {
            inherited_event_count,
            offers: origin != SessionOrigin::Subagent,
            view: ActionCardView::default(),
            admitted_turn: None,
            pending_status: BTreeMap::new(),
        }
    }

    /// Apply one Session event to the fold state (`projection.ts:102-127`).
    ///
    /// Malformed decisions or proposals are ignored rather than failing replay.
    /// Returns [`ActionCardErrorCode::LimitExceeded`] only if a Session exceeds
    /// [`MAX_CARDS_PER_SESSION`] distinct cards.
    pub fn apply(
        mut state: ActionCardState,
        event: &ActionCardProjectionEvent,
    ) -> Result<ActionCardState, ActionCardError> {
        let location = "harness-action-cards::projection::ActionCardProjection::apply (projection.ts:102)";
        if event.seq() < state.inherited_event_count {
            return Ok(state);
        }
        match event {
            ActionCardProjectionEvent::UserMessage {
                action_cards_through: Some(through),
                ..
            } => {
                state.pending_status.retain(|_, seq| *seq > *through);
                Ok(state)
            }
            ActionCardProjectionEvent::UserMessage {
                action_cards_through: None,
                ..
            }
            | ActionCardProjectionEvent::Other { .. } => Ok(state),
            ActionCardProjectionEvent::AssistantMessage {
                turn,
                message_id,
                interrupted,
                content,
                ..
            } => {
                if !state.offers || *interrupted || state.admitted_turn == Some(*turn) {
                    return Ok(state);
                }
                let Some(fields) = card_fields_of(content) else {
                    return Ok(state);
                };
                let Ok(card_id) = ActionCardId::new(message_id.clone()) else {
                    return Ok(state);
                };
                let key = card_id.as_str().to_owned();
                if !state.view.proposals.contains_key(&key)
                    && state.view.proposals.len() >= MAX_CARDS_PER_SESSION
                {
                    return Err(ActionCardError::new(
                        ActionCardErrorCode::LimitExceeded,
                        "Action-card proposals exceeded MAX_CARDS_PER_SESSION.",
                        format!("<= {MAX_CARDS_PER_SESSION} proposals"),
                        format!("{} proposals", state.view.proposals.len()),
                        location,
                        "bound number of action cards per session",
                    ));
                }
                state.view.proposals.insert(
                    key,
                    ActionCardProposal {
                        card_id,
                        turn: *turn,
                        action: fields.action,
                        title: fields.title,
                        brief: fields.brief,
                        details: fields.details,
                    },
                );
                state.admitted_turn = Some(*turn);
                Ok(state)
            }
            ActionCardProjectionEvent::Decision { seq, raw } => {
                apply_decision(state, raw, *seq, location)
            }
            ActionCardProjectionEvent::LegacyPluginRecord {
                seq,
                record_type,
                raw,
            } => {
                if record_type == LEGACY_PLUGIN_RECORD_TYPE {
                    apply_decision(state, raw, *seq, location)
                } else {
                    Ok(state)
                }
            }
        }
    }

    /// Fold a slice of events from initial state.
    pub fn fold(
        origin: SessionOrigin,
        inherited_event_count: u64,
        events: &[ActionCardProjectionEvent],
    ) -> Result<ActionCardState, ActionCardError> {
        let mut state = Self::init(origin, inherited_event_count);
        for event in events {
            state = Self::apply(state, event)?;
        }
        Ok(state)
    }
}

fn apply_decision(
    mut state: ActionCardState,
    raw: &JsonValue,
    seq: u64,
    location: &'static str,
) -> Result<ActionCardState, ActionCardError> {
    let Some(decision) = parse_decision(raw) else {
        return Ok(state);
    };
    let key = decision.card_id.as_str().to_owned();
    if !state.view.decisions.contains_key(&key)
        && state.view.decisions.len() >= MAX_CARDS_PER_SESSION
    {
        return Err(ActionCardError::new(
            ActionCardErrorCode::LimitExceeded,
            "Action-card decisions exceeded MAX_CARDS_PER_SESSION.",
            format!("<= {MAX_CARDS_PER_SESSION} decisions"),
            format!("{} decisions", state.view.decisions.len()),
            location,
            "bound number of action-card decisions per session",
        ));
    }
    state.view.decisions.insert(key.clone(), decision);
    state.pending_status.insert(key, seq);
    Ok(state)
}

/// Status-notice metadata owned by a registered action kind (`index.ts:83-86`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ActionCardStatusMeta {
    /// Sentences added once when this kind's decisions are reported.
    pub status_guidance: Option<String>,
    /// Allowed decision `data` field names; `None` reports all fields.
    pub status_fields: Option<Vec<String>>,
}

impl fmt::Debug for ActionCardStatusMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardStatusMeta")
            .field(
                "status_guidance_bytes",
                &self.status_guidance.as_ref().map(String::len),
            )
            .field(
                "status_fields_len",
                &self.status_fields.as_ref().map(Vec::len),
            )
            .finish()
    }
}

/// Formatted model-facing status notice produced for `agent/pre-step` (`index.ts:179-183`).
#[derive(Clone, PartialEq, Eq)]
pub struct ActionCardStatusNotice {
    /// Highest decision event sequence acknowledged by this notice (`source.through`).
    pub through: u64,
    /// Rendered user-message text (`STATUS_PREAMBLE ... STATUS_CLOSING\n<json>`).
    pub text: String,
}

impl fmt::Debug for ActionCardStatusNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardStatusNotice")
            .field("through", &self.through)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Build the pending action-card status notice for the next model request (`index.ts:166-184`).
///
/// Pending decisions are ordered by their recording sequence number (`pending_status` value),
/// matching chronological insertion order and `status.spec.ts.snap`.
pub fn build_status_notice(
    state: &ActionCardState,
    kind_meta: &BTreeMap<String, ActionCardStatusMeta>,
) -> Result<Option<ActionCardStatusNotice>, ActionCardError> {
    let location = "harness-action-cards::projection::build_status_notice (index.ts:166)";
    if state.pending_status.is_empty() {
        return Ok(None);
    }

    let mut pending_ordered: Vec<(u64, &ActionCardDecision)> = state
        .pending_status
        .iter()
        .filter_map(|(card_id, &seq)| {
            state
                .view
                .decisions
                .get(card_id)
                .map(|decision| (seq, decision))
        })
        .collect();
    if pending_ordered.is_empty() {
        return Ok(None);
    }
    pending_ordered.sort_by(|(seq_a, dec_a), (seq_b, dec_b)| {
        seq_a
            .cmp(seq_b)
            .then_with(|| dec_a.card_id.cmp(&dec_b.card_id))
    });

    let through = pending_ordered
        .iter()
        .map(|(seq, _)| *seq)
        .max()
        .unwrap_or(0);

    let mut seen_guidance = BTreeSet::new();
    let mut header_parts: Vec<&str> = vec![STATUS_PREAMBLE];
    for &(_, receipt) in &pending_ordered {
        if let Some(guidance) = kind_meta
            .get(&receipt.action)
            .and_then(|m| m.status_guidance.as_deref())
        {
            if seen_guidance.insert(guidance) {
                header_parts.push(guidance);
            }
        }
    }
    header_parts.push(STATUS_CLOSING);

    let mut out = header_parts.join(" ");
    push_checked(&mut out, "\n[", MAX_JSON_BYTES, location)?;

    for (idx, &(_, receipt)) in pending_ordered.iter().enumerate() {
        if idx > 0 {
            push_checked(&mut out, ",", MAX_JSON_BYTES, location)?;
        }
        push_checked(&mut out, "{\"action\":", MAX_JSON_BYTES, location)?;
        let escaped_action = json_escape(&receipt.action);
        push_checked(&mut out, &escaped_action, MAX_JSON_BYTES, location)?;

        if let Some(proposal) = state.view.proposals.get(receipt.card_id.as_str()) {
            push_checked(&mut out, ",\"title\":", MAX_JSON_BYTES, location)?;
            let escaped_title = json_escape(&proposal.title);
            push_checked(&mut out, &escaped_title, MAX_JSON_BYTES, location)?;
        }

        push_checked(&mut out, ",\"phase\":", MAX_JSON_BYTES, location)?;
        let escaped_phase = json_escape(&receipt.phase);
        push_checked(&mut out, &escaped_phase, MAX_JSON_BYTES, location)?;

        if let Some(ref data) = receipt.data {
            let filtered = match kind_meta
                .get(&receipt.action)
                .and_then(|m| m.status_fields.as_deref())
            {
                None => data.as_map().clone(),
                Some(allowed) => data
                    .as_map()
                    .iter()
                    .filter(|(k, _)| allowed.iter().any(|field| field == *k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            };
            push_checked(&mut out, ",\"data\":", MAX_JSON_BYTES, location)?;
            write_value(
                &JsonValue::Object(filtered),
                0,
                MAX_JSON_BYTES,
                &mut out,
                location,
            )?;
        }

        push_checked(&mut out, "}", MAX_JSON_BYTES, location)?;
    }

    push_checked(&mut out, "]", MAX_JSON_BYTES, location)?;

    Ok(Some(ActionCardStatusNotice { through, text: out }))
}
