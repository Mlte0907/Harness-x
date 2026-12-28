//! `harness-session-turn-outline` — Pure-`std` DeepSeek `turnOutline`
//! projection fold: every started turn with its `turn/start` seq and bounded
//! prompt/response previews.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session/session-turn-outline/src/types.ts:15-39`
//!     (`TurnOutlineEntry`, `TurnOutlineState`)
//!   - `upstream/dsh/packages/session/session-turn-outline/src/projection.ts:14-45`
//!     (preview limits 50/120 and the bounded `preview` helper)
//!   - `upstream/dsh/packages/session/session-turn-outline/src/projection.ts:70-124`
//!     (`turnOutlineProjectionDefinition`: key/stateVersion 2/init/apply/wire)
//!   - `upstream/dsh/packages/session/session-turn-outline/src/index.ts:18-30`
//!     (plugin name/inject; Cordis registration is host wiring, deferred)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero IO)
//!   - `upstream/blood-guide/traps.txt:19-28` (per-block preview bound so a
//!     multi-megabyte block is never normalized whole, entry-count cap,
//!     zero panics; prompt/response text never enters `Debug`)
//! - **Known differences** (`docs/tasks/M2-batch25.yaml`): preview limits count
//!   Unicode scalar values here; upstream counts UTF-16 code units
//!   (`projection.ts:27-43`), so astral characters clip slightly later — the
//!   stored preview is never longer than the limit in chars and never splits
//!   a character. `apply` returns whether the wire view changed (upstream
//!   array-identity gate, `projection.ts:77-79`): draft-only updates return
//!   `false`. Entries are capped at [`MAX_OUTLINE_ENTRIES`] (Bar v2).
//! - Authored by Muse under the batch25 quota-degradation rule (agy quota
//!   exhausted; see `docs/tasks/M2-batch25.yaml` review_record).

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;

/// Cordis plugin name (`index.ts:18`).
pub const PLUGIN_NAME: &str = "session-turn-outline";
/// Services used by the plugin (`index.ts:20`).
pub const INJECT_SERVICES: &[&str] = &["sessionProjections"];
/// Projection key (`projection.ts:72`).
pub const PROJECTION_KEY: &str = "turnOutline";
/// Projection state version (`projection.ts:73`).
pub const STATE_VERSION: u32 = 2;
/// Prompt preview budget, one rail-card line (`projection.ts:15`).
pub const PROMPT_PREVIEW_LIMIT: usize = 50;
/// Response preview budget, three rail-card lines (`projection.ts:17`).
pub const RESPONSE_PREVIEW_LIMIT: usize = 120;
/// Bar v2 cap on retained outline entries.
pub const MAX_OUTLINE_ENTRIES: usize = 100_000;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// One started turn's outline facts (`types.ts:16-25`).
#[derive(Clone, PartialEq, Eq)]
pub struct TurnOutlineEntry {
    /// Host-assigned turn number (the `turn/start` payload).
    pub turn: u64,
    /// The turn's `turn/start` event seq.
    pub seq: u64,
    /// Bounded first-human-prompt preview; empty until an eligible prompt lands.
    pub prompt: String,
    /// Bounded final-response preview; empty until the turn ends with text.
    pub response: String,
}

impl fmt::Debug for TurnOutlineEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnOutlineEntry")
            .field("turn", &self.turn)
            .field("seq", &self.seq)
            .field("prompt_len", &self.prompt.chars().count())
            .field("response_len", &self.response.chars().count())
            .finish()
    }
}

/// Fold state: served entries plus the open turn's response draft
/// (`types.ts:34-39`). The wire view projects only `turns`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct TurnOutlineState {
    /// Started turns in ascending turn order.
    pub turns: Vec<TurnOutlineEntry>,
    /// Newest text-bearing assistant preview of the open turn; empty outside one.
    pub draft: String,
}

impl fmt::Debug for TurnOutlineState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnOutlineState")
            .field("turns", &self.turns.len())
            .field("draft_len", &self.draft.chars().count())
            .finish()
    }
}

/// One message content block as fold input; only text blocks preview
/// (`projection.ts:26`).
#[derive(Clone, PartialEq, Eq)]
pub enum ContentBlock {
    /// A `text` block.
    Text(String),
    /// Any non-text block (image, tool call, …): skipped.
    Other,
}

impl fmt::Debug for ContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_struct("Text")
                .field("len", &text.chars().count())
                .finish(),
            Self::Other => write!(f, "Other"),
        }
    }
}

/// Space-join text blocks, collapse whitespace, cap at `limit` chars with a
/// trailing ellipsis when clipped (`projection.ts:22-45`). Per-block bound:
/// at most `limit * 2` chars are read from any block, and reading stops once
/// `limit * 2` chars are buffered, so huge blocks are never normalized whole.
pub fn preview(content: &[ContentBlock], limit: usize) -> String {
    if limit == 0 {
        return String::new();
    }
    let bound = limit.saturating_mul(2);
    let mut text = String::new();
    let mut buffered_chars = 0usize;
    let mut unread = false;
    for block in content {
        let ContentBlock::Text(block_text) = block else {
            continue;
        };
        if buffered_chars >= bound {
            unread = true;
            break;
        }
        let mut chunk = String::new();
        let mut chunk_chars = 0usize;
        let mut clipped = false;
        for c in block_text.chars() {
            if chunk_chars >= bound {
                clipped = true;
                break;
            }
            chunk.push(c);
            chunk_chars += 1;
        }
        if !text.is_empty() {
            text.push(' ');
            buffered_chars += 1;
        }
        text.push_str(&chunk);
        buffered_chars += chunk_chars;
        if clipped {
            unread = true;
            break;
        }
    }
    // Collapse whitespace runs and trim (`projection.ts:42`).
    let mut normalized = String::new();
    let mut pending_space = false;
    for c in text.chars() {
        if c.is_whitespace() {
            pending_space = !normalized.is_empty();
        } else {
            if pending_space {
                normalized.push(' ');
                pending_space = false;
            }
            normalized.push(c);
        }
    }
    if normalized.chars().count() > limit - 1 {
        let head: String = normalized.chars().take(limit - 1).collect();
        return format!("{}…", head.trim_end());
    }
    if unread {
        return format!("{normalized}…");
    }
    normalized
}

/// One fold input event, distilled from the session log by the caller.
#[derive(Clone, PartialEq, Eq)]
pub enum OutlineEvent {
    /// `turn/start` (`projection.ts:81-91`).
    TurnStart { turn: u64, seq: u64 },
    /// `user/message`; only `source.kind == "user"` is eligible
    /// (`projection.ts:92-102`).
    UserMessage {
        from_user: bool,
        content: Vec<ContentBlock>,
    },
    /// `assistant/message` (`projection.ts:103-108`).
    AssistantMessage { content: Vec<ContentBlock> },
    /// `turn/end`: commit the draft (`projection.ts:109-114`).
    TurnEnd,
    /// Any other event: state unchanged (`projection.ts:115-116`).
    Other,
}

impl fmt::Debug for OutlineEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TurnStart { turn, seq } => write!(f, "TurnStart({turn}, {seq})"),
            Self::UserMessage { from_user, content } => {
                write!(f, "UserMessage(user={from_user}, blocks={})", content.len())
            }
            Self::AssistantMessage { content } => {
                write!(f, "AssistantMessage(blocks={})", content.len())
            }
            Self::TurnEnd => write!(f, "TurnEnd"),
            Self::Other => write!(f, "Other"),
        }
    }
}

impl TurnOutlineState {
    /// Initial fold state (`projection.ts:68,75`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Wire view: the entries only (`projection.ts:119-123`).
    pub fn view(&self) -> &[TurnOutlineEntry] {
        &self.turns
    }

    /// Fold one event; returns `true` iff the wire view (entries) changed.
    /// Draft-only updates return `false`, mirroring the upstream identity
    /// gate that keeps the change feed quiet (`projection.ts:77-79`).
    pub fn apply(&mut self, event: &OutlineEvent) -> bool {
        match event {
            OutlineEvent::TurnStart { turn, seq } => {
                // Order guard: a boundary that does not advance the turn
                // number keeps the outline sorted (`projection.ts:83-86`).
                if let Some(last) = self.turns.last() {
                    if *turn <= last.turn {
                        return false;
                    }
                }
                if self.turns.len() >= MAX_OUTLINE_ENTRIES {
                    return false;
                }
                self.turns.push(TurnOutlineEntry {
                    turn: *turn,
                    seq: *seq,
                    prompt: String::new(),
                    response: String::new(),
                });
                self.draft.clear();
                true
            }
            OutlineEvent::UserMessage { from_user, content } => {
                if !from_user {
                    return false;
                }
                let Some(last) = self.turns.last() else {
                    return false;
                };
                if !last.prompt.is_empty() {
                    return false;
                }
                let prompt = preview(content, PROMPT_PREVIEW_LIMIT);
                if prompt.is_empty() {
                    return false;
                }
                if let Some(last) = self.turns.last_mut() {
                    last.prompt = prompt;
                }
                true
            }
            OutlineEvent::AssistantMessage { content } => {
                let draft = preview(content, RESPONSE_PREVIEW_LIMIT);
                if draft.is_empty() || draft == self.draft {
                    return false;
                }
                self.draft = draft;
                false
            }
            OutlineEvent::TurnEnd => {
                if self.draft.is_empty() {
                    return false;
                }
                let draft = std::mem::take(&mut self.draft);
                match self.turns.last_mut() {
                    Some(last) if last.response != draft => {
                        last.response = draft;
                        true
                    }
                    _ => false,
                }
            }
            OutlineEvent::Other => false,
        }
    }
}

/// Fold a whole event slice from the initial state.
pub fn fold_turn_outline(events: &[OutlineEvent]) -> Vec<TurnOutlineEntry> {
    let mut state = TurnOutlineState::new();
    for event in events {
        state.apply(event);
    }
    state.turns
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Vec<ContentBlock> {
        vec![ContentBlock::Text(s.to_string())]
    }

    #[test]
    fn preview_joins_collapses_and_caps() {
        assert_eq!(preview(&text("  hello \n\t world  "), 50), "hello world");
        assert_eq!(
            preview(
                &[
                    ContentBlock::Text("one".into()),
                    ContentBlock::Other,
                    ContentBlock::Text("two".into())
                ],
                50
            ),
            "one two"
        );
        let long = "a".repeat(200);
        let capped = preview(&text(&long), PROMPT_PREVIEW_LIMIT);
        assert_eq!(capped.chars().count(), PROMPT_PREVIEW_LIMIT);
        assert!(capped.ends_with('…'));
        assert_eq!(preview(&[], 50), "");
        assert_eq!(preview(&text("x"), 0), "");
        // Non-ASCII/emoji never split.
        let emoji = "🐾".repeat(80);
        let capped = preview(&text(&emoji), PROMPT_PREVIEW_LIMIT);
        assert_eq!(capped.chars().count(), PROMPT_PREVIEW_LIMIT);
    }

    #[test]
    fn fold_tracks_prompt_draft_and_response() {
        let entries = fold_turn_outline(&[
            OutlineEvent::TurnStart { turn: 1, seq: 10 },
            OutlineEvent::UserMessage { from_user: false, content: text("system note") },
            OutlineEvent::UserMessage { from_user: true, content: text("first prompt") },
            // Steering message keeps the first preview.
            OutlineEvent::UserMessage { from_user: true, content: text("steering") },
            OutlineEvent::AssistantMessage { content: text("draft one") },
            OutlineEvent::AssistantMessage { content: text("final answer") },
            OutlineEvent::TurnEnd,
            OutlineEvent::TurnStart { turn: 2, seq: 30 },
            OutlineEvent::UserMessage { from_user: true, content: text("second") },
            OutlineEvent::TurnEnd,
        ]);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].prompt, "first prompt");
        assert_eq!(entries[0].response, "final answer");
        assert_eq!(entries[0].seq, 10);
        assert_eq!(entries[1].prompt, "second");
        assert_eq!(entries[1].response, "");
        assert_eq!(declared_caps().len(), 0);
        assert_eq!(STATE_VERSION, 2);
    }

    #[test]
    fn order_guard_and_draft_gate() {
        let mut s = TurnOutlineState::new();
        assert!(s.apply(&OutlineEvent::TurnStart { turn: 3, seq: 1 }));
        assert!(!s.apply(&OutlineEvent::TurnStart { turn: 3, seq: 2 }));
        assert!(!s.apply(&OutlineEvent::TurnStart { turn: 2, seq: 3 }));
        // Draft-only change: wire view unchanged.
        assert!(!s.apply(&OutlineEvent::AssistantMessage { content: text("wip") }));
        assert_eq!(s.view()[0].response, "");
        assert!(s.apply(&OutlineEvent::TurnEnd));
        assert_eq!(s.view()[0].response, "wip");
        assert!(!s.apply(&OutlineEvent::Other));
        // Debug redacts preview text.
        let dbg = format!("{:?}", s.view()[0]);
        assert!(!dbg.contains("wip"));
    }

    #[test]
    fn huge_block_preview_is_bounded() {
        let huge = "word ".repeat(200_000);
        let capped = preview(&text(&huge), RESPONSE_PREVIEW_LIMIT);
        assert!(capped.chars().count() <= RESPONSE_PREVIEW_LIMIT);
        assert!(capped.ends_with('…'));
    }
}
