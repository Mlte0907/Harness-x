//! Action-card identifiers, proposals, decisions, views, results, and verb policies.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/types.ts:1-80`
//!     (`ActionCardFields`, `ActionCardId`, `ActionCardFence`, `ActionCardProposal`,
//!     `ActionCardDecision`, `ActionCardView`, `ActionCardResult`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:34-67,154`
//!     (`DISMISS`, `STATUS_PREAMBLE`, `STATUS_CLOSING`, `ActionCardVerb`, service name)
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:98,124`
//!     (`actionCards`, `stateVersion: 4`, `plugin:action-cards/decision`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed `ActionCardResult` sum type, nominal
//!     `ActionCardId`)
//!   - `AGENTS.md` §6 (manual `Debug` redacts card IDs, titles, briefs, JSON field keys/values,
//!     and refusal reasons)

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use crate::error::{ActionCardError, ActionCardErrorCode};
use crate::json::JsonValue;

/// Cordis service name (`index.ts:154`).
pub const SERVICE_NAME: &str = "actionCards";

/// Fenced answer block language that offers a card (`fence.ts:5`).
pub const ACTION_CARD_FENCE: &str = "action-card";

/// Built-in user action offered by every card (`index.ts:34`).
pub const DISMISS_VERB: &str = "dismiss";

/// Shared dismissed phase recorded by `dismiss` (`types.ts:30`, `index.ts:323`).
pub const DISMISSED_PHASE: &str = "dismissed";

/// Session projection key (`projection.ts:98`).
pub const PROJECTION_KEY: &str = "actionCards";

/// Session projection state version (`projection.ts:98`).
pub const PROJECTION_STATE_VERSION: u32 = 4;

/// Legacy plugin record type folded as a decision (`projection.ts:124`).
pub const LEGACY_PLUGIN_RECORD_TYPE: &str = "plugin:action-cards/decision";

/// Preamble sentence of the model-facing action-card status notice (`index.ts:36-37`).
pub const STATUS_PREAMBLE: &str = "Latest status of action cards from user actions and background work. These are status facts, not a request to start or retry work. Use these receipts instead of the earlier proposal when describing progress.";

/// Closing sentence of the model-facing action-card status notice (`index.ts:38`).
pub const STATUS_CLOSING: &str = "Continue with the user\u{2019}s current request.";

/// Standard refusal reason strings (`index.ts:276-336`).
pub const REFUSAL_CLOSING: &str = "closing";
/// Refusal reason when the agent is not a live root (`index.ts:277, 310`).
pub const REFUSAL_NOT_LIVE_ROOT: &str = "not-live-root";
/// Refusal reason when the card id has no proposal (`index.ts:279`).
pub const REFUSAL_UNKNOWN: &str = "unknown";
/// Refusal reason when the kind, verb, details, or reconciliation is unavailable (`index.ts:283, 308`).
pub const REFUSAL_UNAVAILABLE: &str = "unavailable";
/// Refusal reason when a global verb lacks global Remote access (`index.ts:284`).
pub const REFUSAL_ACCESS_DENIED: &str = "access-denied";
/// Refusal reason when a writing verb is blocked by a read-only sandbox (`index.ts:335`).
pub const REFUSAL_READ_ONLY: &str = "read-only";

/// Maximum accepted UTF-8 byte length for an [`ActionCardId`] (DoS cap).
pub const MAX_CARD_ID_BYTES: usize = 256;

/// Maximum accepted UTF-8 byte length for an action kind name (DoS cap).
pub const MAX_ACTION_NAME_BYTES: usize = 128;

/// Maximum accepted UTF-8 byte length for a card title (DoS cap).
pub const MAX_TITLE_BYTES: usize = 1_024;

/// Maximum accepted UTF-8 byte length for a card brief (DoS cap).
pub const MAX_BRIEF_BYTES: usize = 4_096;

/// Maximum accepted UTF-8 byte length for a decision phase (DoS cap).
pub const MAX_PHASE_BYTES: usize = 128;

/// Maximum accepted UTF-8 byte length for an answer text scanned by `action_card_fences` (DoS cap).
pub const MAX_FENCE_TEXT_BYTES: usize = 2_097_152;

/// Maximum `action-card` fences extracted from one text block (DoS cap).
pub const MAX_FENCES_PER_TEXT: usize = 256;

/// Maximum cards tracked per Session projection (DoS cap).
pub const MAX_CARDS_PER_SESSION: usize = 4_096;

/// Maximum simultaneously registered action kinds (DoS cap).
pub const MAX_KINDS: usize = 256;

/// Maximum fiber ancestor chain inspected by `is_plugin_stopping` (Bar v2 depth cap).
pub const MAX_FIBER_CHAIN_DEPTH: usize = 128;

/// Branded nominal id of one action card in its Session (`types.ts:12`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionCardId(String);

impl ActionCardId {
    /// Construct a validated non-empty, bounded [`ActionCardId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, ActionCardError> {
        let value = raw.into();
        let location = "harness-action-cards::types::ActionCardId::new (types.ts:12)";
        if value.is_empty() {
            return Err(ActionCardError::new(
                ActionCardErrorCode::InvalidCardId,
                "ActionCardId must be non-empty.",
                format!("non-empty ActionCardId (1..={MAX_CARD_ID_BYTES} bytes)"),
                "0 bytes",
                location,
                "supply a non-empty assistant message id for ActionCardId",
            ));
        }
        if value.len() > MAX_CARD_ID_BYTES {
            return Err(ActionCardError::new(
                ActionCardErrorCode::InvalidCardId,
                "ActionCardId exceeds maximum byte length.",
                format!("<= {MAX_CARD_ID_BYTES} bytes"),
                format!("{} bytes", value.len()),
                location,
                "use a bounded ActionCardId",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying card identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the branded wrapper and return the owned `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for ActionCardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActionCardId(<{} bytes>)", self.0.len())
    }
}

impl fmt::Display for ActionCardId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ActionCardId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ActionCardId {
    type Err = ActionCardError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for ActionCardId {
    type Error = ActionCardError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for ActionCardId {
    type Error = ActionCardError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Kind-defined JSON object fields of a proposal or decision (`types.ts:9`).
///
/// Manual `Debug` logs only the entry count so card field keys and values never leak.
#[derive(Clone, Default, PartialEq)]
pub struct ActionCardFields(BTreeMap<String, JsonValue>);

impl ActionCardFields {
    /// Construct an empty field map.
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Wrap an existing `BTreeMap<String, JsonValue>`.
    pub fn from_map(map: BTreeMap<String, JsonValue>) -> Self {
        Self(map)
    }

    /// Borrow the underlying map.
    pub fn as_map(&self) -> &BTreeMap<String, JsonValue> {
        &self.0
    }

    /// Look up one field value by key.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.0.get(key)
    }

    /// Insert one field entry.
    pub fn insert(&mut self, key: impl Into<String>, value: JsonValue) -> Option<JsonValue> {
        self.0.insert(key.into(), value)
    }

    /// Number of fields.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether no fields are present.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterate over `(key, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &JsonValue)> {
        self.0.iter()
    }

    /// Consume the wrapper and return the underlying map.
    pub fn into_inner(self) -> BTreeMap<String, JsonValue> {
        self.0
    }
}

impl fmt::Debug for ActionCardFields {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ActionCardFields(<{} entries>)", self.0.len())
    }
}

/// One card admitted from an `action-card` block (`types.ts:18-28`).
#[derive(Clone, PartialEq)]
pub struct ActionCardProposal {
    /// Assistant message id that holds the card's block.
    pub card_id: ActionCardId,
    /// Turn whose answer the card follows.
    pub turn: u64,
    /// Registered action kind the card names.
    pub action: String,
    /// Trimmed non-empty card title.
    pub title: String,
    /// Trimmed non-empty summary of what the action does.
    pub brief: String,
    /// Kind-defined JSON details object.
    pub details: ActionCardFields,
}

impl fmt::Debug for ActionCardProposal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardProposal")
            .field("card_id", &self.card_id)
            .field("turn", &self.turn)
            .field("action", &self.action)
            .field("title_bytes", &self.title.len())
            .field("brief_bytes", &self.brief.len())
            .field("details", &self.details)
            .finish()
    }
}

/// Latest recorded decision of one card (`types.ts:31-37`).
#[derive(Clone, PartialEq)]
pub struct ActionCardDecision {
    /// Card identifier.
    pub card_id: ActionCardId,
    /// Action kind name.
    pub action: String,
    /// Recorded phase (`dismissed` or kind-defined phase).
    pub phase: String,
    /// Optional kind-defined decision fields.
    pub data: Option<ActionCardFields>,
}

impl fmt::Debug for ActionCardDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardDecision")
            .field("card_id", &self.card_id)
            .field("action", &self.action)
            .field("phase", &self.phase)
            .field("data", &self.data)
            .finish()
    }
}

/// Open-Session proposals and decisions by card id (`types.ts:40-43`).
#[derive(Clone, Default, PartialEq)]
pub struct ActionCardView {
    /// Proposals keyed by `card_id.as_str()`.
    pub proposals: BTreeMap<String, ActionCardProposal>,
    /// Latest recorded decisions keyed by `card_id.as_str()`.
    pub decisions: BTreeMap<String, ActionCardDecision>,
}

impl fmt::Debug for ActionCardView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionCardView")
            .field("proposals_len", &self.proposals.len())
            .field("decisions_len", &self.decisions.len())
            .finish()
    }
}

/// Result of a user action on a card (`types.ts:51-55`).
#[derive(Clone, PartialEq)]
pub enum ActionCardResult {
    /// Background work started; the kind will record its own progress.
    Accepted,
    /// The decision now in effect.
    Settled {
        /// Effective card decision.
        decision: ActionCardDecision,
    },
    /// The action changed nothing.
    Refused {
        /// Machine-readable refusal reason (e.g., `"unknown"`, `"unavailable"`, `"read-only"`).
        reason: String,
    },
    /// Outcome lost to an unloading owner; the kind reconciles on reopen.
    Unconfirmed {
        /// Reason why the outcome could not be confirmed.
        reason: String,
    },
}

impl ActionCardResult {
    /// Convenience constructor for [`ActionCardResult::Refused`].
    pub fn refused(reason: impl Into<String>) -> Self {
        Self::Refused {
            reason: reason.into(),
        }
    }

    /// Convenience constructor for [`ActionCardResult::Settled`].
    pub fn settled(decision: ActionCardDecision) -> Self {
        Self::Settled { decision }
    }
}

impl fmt::Debug for ActionCardResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted => f.write_str("ActionCardResult::Accepted"),
            Self::Settled { decision } => f
                .debug_struct("ActionCardResult::Settled")
                .field("decision", decision)
                .finish(),
            Self::Refused { reason } => f
                .debug_struct("ActionCardResult::Refused")
                .field("reason_bytes", &reason.len())
                .finish(),
            Self::Unconfirmed { reason } => f
                .debug_struct("ActionCardResult::Unconfirmed")
                .field("reason_bytes", &reason.len())
                .finish(),
        }
    }
}

/// Shared checks one user action verb requires before the kind handles it (`index.ts:62-67`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ActionCardVerb {
    /// The connection must hold global Remote access.
    pub global: bool,
    /// Refused while the Session sandbox mode is `read-only`.
    pub writes: bool,
}
