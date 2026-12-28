//! Tool-pairing balance over an ordered session surface.
//!
//! Compaction rewrites surface positions, so safe cuts are derived from tool-call/result
//! content in current surface order rather than numeric seq intervals or step markers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:1-126`
//!     (`BalanceCache`, `eventDelta`, `extendCache`, `balanceCache`, `cutBalance`,
//!     `toolPairingBalancedBefore`, `toolPairingBalancedAfter`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure value-based
//!     validation, zero ambient I/O or global mutable WeakMap state)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError`, never echoing message text)
//! - **Own design (`own-design`)**:
//!   - Pure `SurfaceNode` / `SurfaceNodeKind` value snapshot replaces live `Session` + `WeakMap`
//!     cache while preserving exact transactional `extend` semantics (validating the full unseen
//!     tail before mutating `ToolPairingBalance`, matching `tool-pairing.ts:44-66`).
//!   - Duplicate surface `SessionSeq` rejection is explicit (DSH `Session.surface.nodes` guarantees
//!     unique seqs by construction).

use std::collections::HashMap;

use harness_llm::{Message, Role};
use harness_types::{ErrorCode, HarnessError};

use crate::seam::{is_compact_checkpoint_source, MessageSource, SessionSeq};

/// Minimal per-node metadata needed for pure tool-pairing balance and region selection.
///
/// Maps DSH `SessionEvent` variants inspected by `tool-pairing.ts:29-38` and `region.ts:132-224`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceNodeKind {
    /// `system/message` node (protected when at surface index 0).
    SystemMessage,
    /// `developer/message` node.
    DeveloperMessage,
    /// `user/message` node; `is_compact_checkpoint` tracks `isCompactCheckpointSource(source)`.
    UserMessage { is_compact_checkpoint: bool },
    /// `assistant/message` node.
    AssistantMessage {
        /// Number of `tool-call` (`ContentBlock::ToolUse`) blocks in `message.content`.
        tool_call_count: usize,
        /// Whether `session.deriveEventMessage(event) !== null` (`region.ts:146-148`).
        is_reply: bool,
    },
    /// `tool/result` node (reduces in-progress tool-call balance by 1).
    ToolResult,
    /// Any other surface event whose tool-call delta is `0`.
    Other,
}

impl SurfaceNodeKind {
    /// Derive a [`SurfaceNodeKind`] from a [`harness_llm::Message`] and optional [`MessageSource`].
    pub fn from_message(message: &Message, source: Option<&MessageSource>) -> Self {
        match message.role {
            Role::System => Self::SystemMessage,
            Role::Developer => Self::DeveloperMessage,
            Role::User => Self::UserMessage {
                is_compact_checkpoint: source.is_some_and(is_compact_checkpoint_source),
            },
            Role::Assistant => Self::AssistantMessage {
                tool_call_count: message.tool_uses().len(),
                is_reply: !message.content.is_empty(),
            },
            Role::Tool => Self::ToolResult,
        }
    }

    /// Return how one surface node changes the in-progress tool-call count, failing closed if
    /// `tool_call_count` exceeds `isize::MAX` instead of silently wrapping (M2-batch10 Advisory A3).
    ///
    /// Mirrors `eventDelta` (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:29-38`).
    pub fn tool_call_delta(self) -> Result<isize, HarnessError> {
        match self {
            Self::AssistantMessage {
                tool_call_count, ..
            } => isize::try_from(tool_call_count).map_err(|_| {
                HarnessError::new(
                    ErrorCode::InvalidState,
                    format!("assistant tool_call_count <= {}", isize::MAX),
                    format!("tool_call_count {tool_call_count} exceeds isize::MAX"),
                    "harness-context::tool_pairing::SurfaceNodeKind::tool_call_delta (upstream: packages/compaction/compaction/src/tool-pairing.ts:29-38)",
                    "ensure assistant tool_call_count fits within isize::MAX",
                )
            }),
            Self::ToolResult => Ok(-1),
            Self::SystemMessage
            | Self::DeveloperMessage
            | Self::UserMessage { .. }
            | Self::Other => Ok(0),
        }
    }
}

/// One node on the current session surface in surface order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceNode {
    pub seq: SessionSeq,
    pub kind: SurfaceNodeKind,
}

impl SurfaceNode {
    /// Construct a [`SurfaceNode`].
    pub const fn new(seq: SessionSeq, kind: SurfaceNodeKind) -> Self {
        Self { seq, kind }
    }
}

/// Incremental tool-pairing balance state for one ordered session surface.
///
/// Mirrors `BalanceCache` (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:11-24`):
/// a surface of `N` nodes has `N + 1` cuts where `cut_balanced[i]` is the cut immediately
/// before node `i` and `cut_balanced[N]` is the cut after the surface tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolPairingBalance {
    /// Surface rewrite generation label (optional caller-owned generation counter).
    generation: u64,
    /// `N + 1` cut balance flags (`cut_balanced[0] == true`).
    cut_balanced: Vec<bool>,
    /// Current surface index of each `SessionSeq`.
    index_by_seq: HashMap<SessionSeq, usize>,
    /// Unanswered tool calls remaining after the processed surface tail.
    in_progress_tool_calls: usize,
}

impl Default for ToolPairingBalance {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ToolPairingBalance {
    /// Construct an empty balance state for `generation` whose single leading cut is balanced.
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            cut_balanced: vec![true],
            index_by_seq: HashMap::new(),
            in_progress_tool_calls: 0,
        }
    }

    /// Build a complete balance state from an ordered slice of surface nodes.
    pub fn build(nodes: &[SurfaceNode]) -> Result<Self, HarnessError> {
        Self::build_for_generation(0, nodes)
    }

    /// Build a complete balance state tagged with a surface rewrite `generation`.
    pub fn build_for_generation(
        generation: u64,
        nodes: &[SurfaceNode],
    ) -> Result<Self, HarnessError> {
        let mut state = Self::new(generation);
        state.extend(nodes)?;
        Ok(state)
    }

    /// Synchronize this balance state with `generation` and the full current `nodes` slice,
    /// rebuilding on generation change or surface shrink and extending incrementally on append.
    ///
    /// Mirrors `balanceCache` (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:71-90`).
    pub fn sync(&mut self, generation: u64, nodes: &[SurfaceNode]) -> Result<(), HarnessError> {
        let processed = self.processed_len();
        if self.generation != generation || processed > nodes.len() {
            *self = Self::build_for_generation(generation, nodes)?;
            return Ok(());
        }
        if processed < nodes.len() {
            self.extend(&nodes[processed..])?;
        }
        Ok(())
    }

    /// Atomically fold an unseen surface `tail` into this balance state.
    ///
    /// Validates the entire tail before mutating `self`, matching `extendCache`
    /// (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:41-68`) so a corrupt
    /// append never leaves a partially advanced state behind.
    pub fn extend(&mut self, tail: &[SurfaceNode]) -> Result<(), HarnessError> {
        let processed = self.processed_len();
        let mut pending_cuts = Vec::with_capacity(tail.len());
        let mut pending_indices = HashMap::with_capacity(tail.len());
        let mut in_progress = isize::try_from(self.in_progress_tool_calls).map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidState,
                format!("in_progress_tool_calls <= {}", isize::MAX),
                format!(
                    "in_progress_tool_calls {} exceeds isize::MAX",
                    self.in_progress_tool_calls
                ),
                "harness-context::tool_pairing::ToolPairingBalance::extend",
                "ensure in-progress tool-call balance fits within isize::MAX",
            )
        })?;

        for (offset, node) in tail.iter().enumerate() {
            if self.index_by_seq.contains_key(&node.seq) || pending_indices.contains_key(&node.seq)
            {
                return Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    "unique SessionSeq per surface node",
                    format!("duplicate surface seq {}", node.seq),
                    "harness-context::tool_pairing::ToolPairingBalance::extend (upstream: packages/compaction/compaction/src/tool-pairing.ts:41-68)",
                    "ensure every node on the current session surface carries a distinct SessionSeq",
                ));
            }
            let delta = node.kind.tool_call_delta().map_err(|mut err| {
                err.found = format!("{} at surface seq {}", err.found, node.seq);
                err
            })?;
            in_progress = in_progress.checked_add(delta).ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::InvalidState,
                    "in-progress tool call count within isize range",
                    format!("overflow at surface seq {}", node.seq),
                    "harness-context::tool_pairing::ToolPairingBalance::extend",
                    "ensure assistant tool_call_count does not overflow counter bounds",
                )
            })?;
            if in_progress < 0 {
                return Err(HarnessError::new(
                    ErrorCode::InvalidState,
                    "preceding open tool-call before tool/result",
                    format!(
                        "tool/result at surface seq {} has no matching tool-call (corrupt surface)",
                        node.seq
                    ),
                    "harness-context::tool_pairing::ToolPairingBalance::extend (upstream: packages/compaction/compaction/src/tool-pairing.ts:57-59)",
                    "repair the surface so every tool/result answers an earlier assistant tool-call",
                ));
            }
            pending_indices.insert(node.seq, processed + offset);
            pending_cuts.push(in_progress == 0);
        }

        self.index_by_seq.extend(pending_indices);
        self.cut_balanced.extend(pending_cuts);
        self.in_progress_tool_calls = in_progress as usize;
        Ok(())
    }

    /// Surface rewrite generation tracked by this state.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of processed surface nodes.
    pub fn processed_len(&self) -> usize {
        self.cut_balanced.len() - 1
    }

    /// Number of unanswered tool calls after the surface tail.
    pub const fn in_progress_tool_calls(&self) -> usize {
        self.in_progress_tool_calls
    }

    /// Whether the surface tail itself is tool-pairing balanced (`in_progress_tool_calls == 0`).
    pub const fn is_tail_balanced(&self) -> bool {
        self.in_progress_tool_calls == 0
    }

    /// Return whether cut `cut_idx` (`0..=processed_len()`) is balanced.
    pub fn balanced_at_cut(&self, cut_idx: usize) -> Option<bool> {
        self.cut_balanced.get(cut_idx).copied()
    }

    /// Whether the cut immediately before `seq` is tool-pairing balanced.
    ///
    /// Mirrors `toolPairingBalancedBefore`
    /// (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:110-112`).
    pub fn balanced_before(&self, seq: SessionSeq) -> Result<bool, HarnessError> {
        self.cut_balance(seq, 0)
    }

    /// Whether the cut immediately after `seq` is tool-pairing balanced.
    ///
    /// Mirrors `toolPairingBalancedAfter`
    /// (`upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:123-125`).
    pub fn balanced_after(&self, seq: SessionSeq) -> Result<bool, HarnessError> {
        self.cut_balance(seq, 1)
    }

    fn cut_balance(&self, seq: SessionSeq, offset: usize) -> Result<bool, HarnessError> {
        let index = self.index_by_seq.get(&seq).copied().ok_or_else(|| {
            HarnessError::new(
                ErrorCode::NotFound,
                "SessionSeq present on the current session surface",
                format!("surface seq {seq} not found"),
                "harness-context::tool_pairing::ToolPairingBalance::cut_balance (upstream: packages/compaction/compaction/src/tool-pairing.ts:93-100)",
                "pass a SessionSeq that belongs to the current surface snapshot",
            )
        })?;
        self.cut_balanced
            .get(index + offset)
            .copied()
            .ok_or_else(|| {
                HarnessError::new(
                    ErrorCode::InvalidState,
                    "valid cut index within balance table",
                    format!("cut index {} out of bounds", index + offset),
                    "harness-context::tool_pairing::ToolPairingBalance::cut_balance",
                    "rebuild ToolPairingBalance from the current surface",
                )
            })
    }
}

/// One-shot check whether the cut immediately before `seq` is tool-pairing balanced.
///
/// Mirrors `toolPairingBalancedBefore` (`compaction/src/tool-pairing.ts:110-112`).
pub fn tool_pairing_balanced_before(
    nodes: &[SurfaceNode],
    seq: SessionSeq,
) -> Result<bool, HarnessError> {
    ToolPairingBalance::build(nodes)?.balanced_before(seq)
}

/// One-shot check whether the cut immediately after `seq` is tool-pairing balanced.
///
/// Mirrors `toolPairingBalancedAfter` (`compaction/src/tool-pairing.ts:123-125`).
pub fn tool_pairing_balanced_after(
    nodes: &[SurfaceNode],
    seq: SessionSeq,
) -> Result<bool, HarnessError> {
    ToolPairingBalance::build(nodes)?.balanced_after(seq)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> SessionSeq {
        SessionSeq::new(n)
    }

    #[test]
    fn balanced_cuts_across_multi_tool_step_prevent_splitting_pairs() {
        let nodes = vec![
            SurfaceNode::new(s(0), SurfaceNodeKind::SystemMessage),
            SurfaceNode::new(
                s(1),
                SurfaceNodeKind::UserMessage {
                    is_compact_checkpoint: false,
                },
            ),
            SurfaceNode::new(
                s(2),
                SurfaceNodeKind::AssistantMessage {
                    tool_call_count: 2,
                    is_reply: true,
                },
            ),
            SurfaceNode::new(s(3), SurfaceNodeKind::ToolResult),
            SurfaceNode::new(s(4), SurfaceNodeKind::ToolResult),
            SurfaceNode::new(
                s(5),
                SurfaceNodeKind::AssistantMessage {
                    tool_call_count: 0,
                    is_reply: true,
                },
            ),
        ];

        let balance = ToolPairingBalance::build(&nodes).unwrap();
        assert!(balance.is_tail_balanced());
        assert_eq!(balance.in_progress_tool_calls(), 0);

        // Before/after user and before assistant(2 calls): balanced.
        assert!(balance.balanced_before(s(0)).unwrap());
        assert!(balance.balanced_after(s(1)).unwrap());
        assert!(balance.balanced_before(s(2)).unwrap());

        // Inside the 2-call tool pair: unbalanced after seq 2, before/after seq 3, before seq 4.
        assert!(!balance.balanced_after(s(2)).unwrap());
        assert!(!balance.balanced_before(s(3)).unwrap());
        assert!(!balance.balanced_after(s(3)).unwrap());
        assert!(!balance.balanced_before(s(4)).unwrap());

        // After the second tool result (seq 4): balanced again!
        assert!(balance.balanced_after(s(4)).unwrap());
        assert!(balance.balanced_before(s(5)).unwrap());
        assert!(balance.balanced_after(s(5)).unwrap());

        // One-shot helpers agree.
        assert!(!tool_pairing_balanced_after(&nodes, s(2)).unwrap());
        assert!(tool_pairing_balanced_after(&nodes, s(4)).unwrap());
    }

    #[test]
    fn corrupt_orphan_tool_result_fails_closed_without_partial_mutation() {
        let prefix = vec![
            SurfaceNode::new(
                s(1),
                SurfaceNodeKind::UserMessage {
                    is_compact_checkpoint: false,
                },
            ),
            SurfaceNode::new(
                s(2),
                SurfaceNodeKind::AssistantMessage {
                    tool_call_count: 1,
                    is_reply: true,
                },
            ),
        ];
        let mut balance = ToolPairingBalance::build(&prefix).unwrap();
        assert_eq!(balance.processed_len(), 2);
        assert_eq!(balance.in_progress_tool_calls(), 1);

        // Two tool results for one call -> second goes negative -> transactional rollback.
        let bad_tail = vec![
            SurfaceNode::new(s(3), SurfaceNodeKind::ToolResult),
            SurfaceNode::new(s(4), SurfaceNodeKind::ToolResult),
        ];
        let err = balance.extend(&bad_tail).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(err.found.contains("seq 4"));
        // State must remain untouched at prefix length 2!
        assert_eq!(balance.processed_len(), 2);
        assert_eq!(balance.in_progress_tool_calls(), 1);
        assert_eq!(balance.balanced_before(s(3)).unwrap_err().code, ErrorCode::NotFound);
    }

    #[test]
    fn missing_seq_and_duplicate_seq_return_structured_errors() {
        let nodes = vec![SurfaceNode::new(s(10), SurfaceNodeKind::SystemMessage)];
        let balance = ToolPairingBalance::build(&nodes).unwrap();
        let missing = balance.balanced_before(s(99)).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);

        let dup = vec![
            SurfaceNode::new(s(10), SurfaceNodeKind::SystemMessage),
            SurfaceNode::new(s(10), SurfaceNodeKind::Other),
        ];
        let dup_err = ToolPairingBalance::build(&dup).unwrap_err();
        assert_eq!(dup_err.code, ErrorCode::InvalidState);
    }

    #[test]
    fn sync_extends_on_same_generation_and_rebuilds_on_generation_change() {
        let mut balance = ToolPairingBalance::new(1);
        let first = vec![SurfaceNode::new(
            s(1),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: 1,
                is_reply: true,
            },
        )];
        balance.sync(1, &first).unwrap();
        assert!(!balance.is_tail_balanced());

        let extended = vec![first[0], SurfaceNode::new(s(2), SurfaceNodeKind::ToolResult)];
        balance.sync(1, &extended).unwrap();
        assert!(balance.is_tail_balanced());

        // Replacement at generation 2 puts high seq 50 at index 0.
        let rewritten = vec![SurfaceNode::new(
            s(50),
            SurfaceNodeKind::UserMessage {
                is_compact_checkpoint: true,
            },
        )];
        balance.sync(2, &rewritten).unwrap();
        assert_eq!(balance.generation(), 2);
        assert_eq!(balance.processed_len(), 1);
        assert!(balance.balanced_after(s(50)).unwrap());
        assert_eq!(balance.balanced_before(s(1)).unwrap_err().code, ErrorCode::NotFound);
    }

    #[test]
    fn surface_node_kind_from_harness_llm_messages() {
        use crate::seam::{compact_checkpoint_source, CompactionId};
        use harness_llm::ContentBlock;
        use harness_types::{MessageId, ToolCallId};

        let sys = Message::system(MessageId::new("m0").unwrap(), "system");
        assert_eq!(
            SurfaceNodeKind::from_message(&sys, Some(&MessageSource::system_prompt())),
            SurfaceNodeKind::SystemMessage
        );

        let cp = MessageSource::from(compact_checkpoint_source(
            CompactionId::new("cmp-1").unwrap(),
            None,
        ));
        let cp_msg = Message::user(MessageId::new("m1").unwrap(), "summary");
        assert_eq!(
            SurfaceNodeKind::from_message(&cp_msg, Some(&cp)),
            SurfaceNodeKind::UserMessage {
                is_compact_checkpoint: true,
            }
        );

        let call = ToolCallId::new("c1").unwrap();
        let asst = Message::assistant(
            MessageId::new("m2").unwrap(),
            vec![ContentBlock::tool_use(call.clone(), "ls", "{}")],
            "deepseek",
            "deepseek-chat",
        );
        assert_eq!(
            SurfaceNodeKind::from_message(&asst, Some(&MessageSource::model())),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: 1,
                is_reply: true,
            }
        );

        let tool_res = Message::tool_result(MessageId::new("m3").unwrap(), call, "ok", false);
        assert_eq!(
            SurfaceNodeKind::from_message(&tool_res, Some(&MessageSource::tool())),
            SurfaceNodeKind::ToolResult
        );
    }

    #[test]
    fn advisory_a3_tool_call_count_exceeding_isize_max_errors_without_wrapping() {
        let just_over = (isize::MAX as usize) + 1;
        for bad_count in [just_over, usize::MAX] {
            let kind = SurfaceNodeKind::AssistantMessage {
                tool_call_count: bad_count,
                is_reply: true,
            };
            let err = kind.tool_call_delta().unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidState);
            assert!(err.found.contains("exceeds isize::MAX"));
        }

        // Verify transactional rollback when an overflowing assistant node follows a valid prefix.
        let mut balance = ToolPairingBalance::build(&[SurfaceNode::new(
            s(1),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: 1,
                is_reply: true,
            },
        )])
        .unwrap();
        let overflow_tail = vec![SurfaceNode::new(
            s(2),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: usize::MAX,
                is_reply: true,
            },
        )];
        let err = balance.extend(&overflow_tail).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidState);
        assert!(err.found.contains("exceeds isize::MAX"));
        assert!(err.found.contains("seq 2"));
        // State untouched: must NOT have wrapped usize::MAX to -1 and closed the open call!
        assert_eq!(balance.processed_len(), 1);
        assert_eq!(balance.in_progress_tool_calls(), 1);
    }
}
