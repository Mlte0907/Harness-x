//! Pure surface region selection, boundary validation, and budget-based oldest omission.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/region.ts:44-50` (`SurfaceSelection`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/region.ts:132-232`
//!     (`systemHead`, `isAssistantReply`, `unreadStepIndex`, `selectCompactableRange`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/region.ts:390-416`
//!     (`validateSurfaceRegion`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/region.ts:489-536`
//!     (`inputTokens`, `oldestToOmit`, `isCheckpoint`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure value-based
//!     functions, zero I/O, zero `Session` mutation)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError`, never echoing message text)
//! - **Deferred scope (recorded in `docs/tasks/M2-batch9.yaml`)**:
//!   - Async transaction orchestration (`compactSurfaceRegion`), durable lock scanning
//!     (`inspectCompactionEntryState`, `assertNoActiveCompaction`), live `TokenMeter` snapshotting
//!     (`prepareCompaction`), stability checks across async summarization
//!     (`assertWholeSurfaceUnchanged`, `assertSelectedSpanStable`), summarizer retry/recovery loop
//!     (`summarizeCompaction`), and session log commit / surface replace (`commitCompactionBody`).

use harness_types::{ErrorCode, HarnessError};

use crate::seam::SessionSeq;
use crate::tool_pairing::{SurfaceNode, SurfaceNodeKind, ToolPairingBalance};

/// Route-priced token measurement for one surface node.
///
/// Mirrors `TokenMeasurement['nodes'][i]` consumed by `selectCompactableRange` (`region.ts:193-230`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PricedNode {
    pub seq: SessionSeq,
    pub tokens: u64,
}

impl PricedNode {
    /// Construct a [`PricedNode`].
    pub const fn new(seq: SessionSeq, tokens: u64) -> Self {
        Self { seq, tokens }
    }
}

/// Inclusive positional range selected for compaction along with its route-priced token total.
///
/// Mirrors the return type of `selectCompactableRange` (`region.ts:191`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactableRange {
    pub start: SessionSeq,
    pub end: SessionSeq,
    pub tokens: u64,
}

/// One validated inclusive span of current surface positions.
///
/// Mirrors `SurfaceSelection` (`upstream/dsh/packages/compaction/compaction-basic/src/region.ts:44-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceSelection {
    pub start: SessionSeq,
    pub end: SessionSeq,
    pub start_idx: usize,
    pub end_idx: usize,
    pub shadowed_seqs: Vec<SessionSeq>,
}

fn has_system_head(surface: &[SurfaceNode]) -> bool {
    matches!(
        surface.first().map(|node| node.kind),
        Some(SurfaceNodeKind::SystemMessage)
    )
}

fn is_assistant_reply(kind: SurfaceNodeKind) -> bool {
    matches!(kind, SurfaceNodeKind::AssistantMessage { is_reply: true, .. })
}

fn is_compact_checkpoint(kind: SurfaceNodeKind) -> bool {
    matches!(
        kind,
        SurfaceNodeKind::UserMessage {
            is_compact_checkpoint: true
        }
    )
}

/// Index of the assistant message whose tool results no later assistant message has read,
/// or `None` when the surface does not end in such a balanced step (`region.ts:154-160`).
fn unread_step_index(
    surface: &[SurfaceNode],
    balance: &ToolPairingBalance,
) -> Result<Option<usize>, HarnessError> {
    let assistant_idx = surface.iter().rposition(|n| is_assistant_reply(n.kind));
    let result_idx = surface
        .iter()
        .rposition(|n| matches!(n.kind, SurfaceNodeKind::ToolResult));

    let (Some(a_idx), Some(r_idx)) = (assistant_idx, result_idx) else {
        return Ok(None);
    };
    if r_idx < a_idx {
        return Ok(None);
    }
    if balance.balanced_after(surface[r_idx].seq)? {
        Ok(Some(a_idx))
    } else {
        Ok(None)
    }
}

/// Resolve the answered compactable history from the first non-system surface node through
/// the last answered balanced boundary, never splitting an assistant tool-call/result pair.
///
/// Mirrors `selectCompactableRange`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/region.ts:187-232`):
/// - An initial `SystemMessage` at surface index `0` is never inside the returned range.
/// - With `keep_unread == true`, balanced trailing tool results that no later assistant message
///   has read remain outside the range together with the assistant message that called them.
/// - Positive `retain_tokens` retains whole trailing surface nodes until their summed route price
///   reaches `retain_tokens` (stopping as soon as `retained >= retain_tokens`).
/// - The cutoff walks backward until the last compacted node is answered and its trailing cut is
///   tool-pairing balanced (`ToolPairingBalance::balanced_after`).
/// - Returns `Ok(None)` when `priced_nodes` is empty or no safe answered range exists.
pub fn select_compactable_range(
    surface: &[SurfaceNode],
    priced_nodes: &[PricedNode],
    retain_tokens: u64,
    keep_unread: bool,
) -> Result<Option<CompactableRange>, HarnessError> {
    if priced_nodes.is_empty() {
        return Ok(None);
    }
    if surface.len() != priced_nodes.len()
        || surface
            .iter()
            .zip(priced_nodes.iter())
            .any(|(node, priced)| node.seq != priced.seq)
    {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "priced_nodes sequence matching surface nodes one-to-one",
            format!(
                "surface len {} vs priced_nodes len {} or mismatched SessionSeq order",
                surface.len(),
                priced_nodes.len()
            ),
            "harness-context::region::select_compactable_range (upstream: packages/compaction/compaction-basic/src/region.ts:197-202)",
            "measure token prices against the exact current surface snapshot before selecting a range",
        ));
    }

    let balance = ToolPairingBalance::build(surface)?;
    let first_idx = usize::from(has_system_head(surface));
    let unread_idx = if keep_unread {
        unread_step_index(surface, &balance)?
    } else {
        None
    };

    let mut keep_from_idx = surface.len();
    let mut retained: u64 = 0;
    let unread_limit = unread_idx.unwrap_or(surface.len());
    while keep_from_idx > first_idx && (keep_from_idx > unread_limit || retained < retain_tokens) {
        keep_from_idx -= 1;
        retained = retained.saturating_add(priced_nodes[keep_from_idx].tokens);
    }

    while keep_from_idx > first_idx {
        let node = &surface[keep_from_idx - 1];
        let answered = is_assistant_reply(node.kind)
            || matches!(node.kind, SurfaceNodeKind::ToolResult)
            || (Some(keep_from_idx) == unread_idx && !is_compact_checkpoint(node.kind));
        if answered && balance.balanced_after(node.seq)? {
            break;
        }
        keep_from_idx -= 1;
    }

    if keep_from_idx <= first_idx {
        return Ok(None);
    }

    let start = surface[first_idx].seq;
    let end = surface[keep_from_idx - 1].seq;
    let tokens = priced_nodes[first_idx..keep_from_idx]
        .iter()
        .fold(0u64, |acc, node| acc.saturating_add(node.tokens));
    Ok(Some(CompactableRange { start, end, tokens }))
}

/// Validate one requested inclusive surface-position span `[start, end]`.
///
/// Mirrors `validateSurfaceRegion`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/region.ts:390-416`):
/// rejects missing boundaries, reversed positional order, inclusion of the protected initial
/// system message at index `0`, and unbalanced tool-pairing boundaries.
pub fn validate_surface_region(
    surface: &[SurfaceNode],
    start: SessionSeq,
    end: SessionSeq,
) -> Result<SurfaceSelection, HarnessError> {
    let start_idx = surface.iter().position(|n| n.seq == start).ok_or_else(|| {
        HarnessError::new(
            ErrorCode::NotFound,
            "start SessionSeq present in surface",
            format!("start seq {start} not found in surface"),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:394)",
            "pass a start SessionSeq that belongs to the current surface",
        )
    })?;
    let end_idx = surface.iter().position(|n| n.seq == end).ok_or_else(|| {
        HarnessError::new(
            ErrorCode::NotFound,
            "end SessionSeq present in surface",
            format!("end seq {end} not found in surface"),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:395)",
            "pass an end SessionSeq that belongs to the current surface",
        )
    })?;
    if start_idx > end_idx {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "start surface position <= end surface position",
            format!(
                "start seq {start} (position {start_idx}) is after end seq {end} (position {end_idx})"
            ),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:396-400)",
            "order start and end according to current surface positions, not numeric seq values",
        ));
    }
    if start_idx == 0 && has_system_head(surface) {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "range excluding protected initial system message at surface index 0",
            format!("start seq {start} at position 0 is a system/message"),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:403-405)",
            "begin the compacted range at or after surface index 1 when a system head is present",
        ));
    }

    let balance = ToolPairingBalance::build(surface)?;
    if !balance.balanced_before(start)? {
        return Err(HarnessError::new(
            ErrorCode::InvalidState,
            "tool-pairing balanced boundary before start seq",
            format!("start seq {start} splits an open tool-call/result pair"),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:407-409)",
            "start the range at a cut where in_progress_tool_calls == 0",
        ));
    }
    if !balance.balanced_after(end)? {
        return Err(HarnessError::new(
            ErrorCode::InvalidState,
            "tool-pairing balanced boundary after end seq",
            format!("end seq {end} splits an open tool-call/result pair"),
            "harness-context::region::validate_surface_region (upstream: packages/compaction/compaction-basic/src/region.ts:411-413)",
            "end the range at a cut where all preceding tool calls have received results",
        ));
    }

    let shadowed_seqs = surface[start_idx..=end_idx]
        .iter()
        .map(|node| node.seq)
        .collect();
    Ok(SurfaceSelection {
        start,
        end,
        start_idx,
        end_idx,
        shadowed_seqs,
    })
}

/// Estimated summary-request input tokens carrying nodes priced `node_tokens` in total.
///
/// Mirrors `inputTokens` (`upstream/dsh/packages/compaction/compaction-basic/src/region.ts:489-491`):
/// `ceil(input_scale * (fixed_tokens + node_tokens))`.
pub fn estimate_request_input_tokens(
    fixed_tokens: u64,
    node_tokens: u64,
    input_scale: f64,
) -> Result<u64, HarnessError> {
    if !input_scale.is_finite() || input_scale < 1.0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "finite input_scale >= 1.0",
            format!("input_scale={input_scale}"),
            "harness-context::region::estimate_request_input_tokens (upstream: packages/compaction/compaction-basic/src/region.ts:448-491)",
            "pass a finite input_scale >= 1.0",
        ));
    }
    let sum = fixed_tokens.saturating_add(node_tokens) as f64;
    let scaled = (input_scale * sum).ceil();
    if !scaled.is_finite() || scaled < 0.0 {
        return Ok(u64::MAX);
    }
    if scaled >= u64::MAX as f64 {
        return Ok(u64::MAX);
    }
    Ok(scaled as u64)
}

/// Select the oldest selected nodes to omit so that the newest ones fit `limit_tokens`,
/// never splitting a tool-call/result pair.
///
/// Mirrors `oldestToOmit`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/region.ts:512-531`):
/// - A leading compaction checkpoint (`selected_nodes[0]`) is always retained.
/// - Without a leading checkpoint, reserves `omission_note_tokens` for the omission marker.
/// - Returns `Ok(None)` when nothing needs to be omitted (all selected nodes fit) or when no
///   allowed balanced start fits `limit_tokens`.
pub fn select_oldest_to_omit(
    selected_nodes: &[SurfaceNode],
    node_tokens: &[u64],
    fixed_tokens: u64,
    input_scale: f64,
    omission_note_tokens: u64,
    limit_tokens: u64,
) -> Result<Option<Vec<SessionSeq>>, HarnessError> {
    if selected_nodes.len() != node_tokens.len() {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "node_tokens length matching selected_nodes length",
            format!(
                "selected_nodes len {} vs node_tokens len {}",
                selected_nodes.len(),
                node_tokens.len()
            ),
            "harness-context::region::select_oldest_to_omit (upstream: packages/compaction/compaction-basic/src/region.ts:512-531)",
            "provide one token estimate per selected surface node",
        ));
    }
    if selected_nodes.is_empty() {
        return Ok(None);
    }
    // Validate input_scale up front so invalid scale fails consistently even on short spans.
    let _ = estimate_request_input_tokens(fixed_tokens, 0, input_scale)?;

    let balance = ToolPairingBalance::build(selected_nodes)?;
    let lead = usize::from(is_compact_checkpoint(selected_nodes[0].kind));
    let mut kept_tokens = if lead == 0 {
        omission_note_tokens
    } else {
        node_tokens[0]
    };
    let mut keep_from: Option<usize> = None;

    for index in (lead..selected_nodes.len()).rev() {
        kept_tokens = kept_tokens.saturating_add(node_tokens[index]);
        let estimated = estimate_request_input_tokens(fixed_tokens, kept_tokens, input_scale)?;
        if estimated > limit_tokens {
            break;
        }
        if index == lead || balance.balanced_after(selected_nodes[index - 1].seq)? {
            keep_from = Some(index);
        }
    }

    match keep_from {
        None => Ok(None),
        Some(idx) if idx == lead => Ok(None),
        Some(idx) => Ok(Some(
            selected_nodes[lead..idx]
                .iter()
                .map(|node| node.seq)
                .collect(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(n: u64) -> SessionSeq {
        SessionSeq::new(n)
    }

    fn sys(seq: u64) -> SurfaceNode {
        SurfaceNode::new(s(seq), SurfaceNodeKind::SystemMessage)
    }

    fn user(seq: u64) -> SurfaceNode {
        SurfaceNode::new(
            s(seq),
            SurfaceNodeKind::UserMessage {
                is_compact_checkpoint: false,
            },
        )
    }

    fn checkpoint(seq: u64) -> SurfaceNode {
        SurfaceNode::new(
            s(seq),
            SurfaceNodeKind::UserMessage {
                is_compact_checkpoint: true,
            },
        )
    }

    fn asst(seq: u64, calls: usize) -> SurfaceNode {
        SurfaceNode::new(
            s(seq),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: calls,
                is_reply: true,
            },
        )
    }

    fn empty_asst(seq: u64) -> SurfaceNode {
        SurfaceNode::new(
            s(seq),
            SurfaceNodeKind::AssistantMessage {
                tool_call_count: 0,
                is_reply: false,
            },
        )
    }

    fn tool(seq: u64) -> SurfaceNode {
        SurfaceNode::new(s(seq), SurfaceNodeKind::ToolResult)
    }

    #[test]
    fn select_compactable_range_empty_and_all_retained() {
        // Empty surface returns None.
        assert_eq!(select_compactable_range(&[], &[], 0, true).unwrap(), None);

        // System + unanswered user: nothing answered yet -> None.
        let surface = vec![sys(0), user(1)];
        let priced = vec![PricedNode::new(s(0), 100), PricedNode::new(s(1), 50)];
        assert_eq!(
            select_compactable_range(&surface, &priced, 0, true).unwrap(),
            None
        );

        // Retain budget covers entire non-system history -> all retained -> None.
        let surface2 = vec![sys(0), user(1), asst(2, 0)];
        let priced2 = vec![
            PricedNode::new(s(0), 100),
            PricedNode::new(s(1), 50),
            PricedNode::new(s(2), 50),
        ];
        assert_eq!(
            select_compactable_range(&surface2, &priced2, 100, true).unwrap(),
            None
        );
    }

    #[test]
    fn select_compactable_range_exact_budget_and_over_budget() {
        // Surface: sys(0:100), u(1:40), a(2:60), u(3:30), a(4:70)
        let surface = vec![sys(0), user(1), asst(2, 0), user(3), asst(4, 0)];
        let priced = vec![
            PricedNode::new(s(0), 100),
            PricedNode::new(s(1), 40),
            PricedNode::new(s(2), 60),
            PricedNode::new(s(3), 30),
            PricedNode::new(s(4), 70),
        ];

        // retain_tokens = 100 == exact sum of u(3:30) + a(4:70) -> keeps [3, 4], compacts [1..=2] (100 tokens).
        let exact = select_compactable_range(&surface, &priced, 100, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            exact,
            CompactableRange {
                start: s(1),
                end: s(2),
                tokens: 100,
            }
        );

        // retain_tokens = 101 -> exceeds [3, 4] (100), must also retain a(2:60), leaving only u(1) unanswered -> None.
        assert_eq!(
            select_compactable_range(&surface, &priced, 101, false).unwrap(),
            None
        );

        // retain_tokens = 0 -> compacts all non-system answered history [1..=4] (200 tokens).
        let zero_retain = select_compactable_range(&surface, &priced, 0, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            zero_retain,
            CompactableRange {
                start: s(1),
                end: s(4),
                tokens: 200,
            }
        );
    }

    #[test]
    fn select_compactable_range_never_splits_tool_pairing_across_budget_boundary() {
        // Surface:
        //   0: sys (100)
        //   1: user (30)
        //   2: asst(0) (30)     -- balanced after 2
        //   3: user (20)
        //   4: asst(2 calls) (40)
        //   5: tool_result (50) -- UNBALANCED after 5!
        //   6: tool_result (50) -- balanced after 6
        //   7: asst(0) (30)     -- balanced after 7
        //
        // With retain_tokens = 80:
        //   Walk backwards: idx 7 (30) -> idx 6 (50, retained = 80 >= 80, stops at keep_from = 6).
        //   Cut before idx 6 is after seq 5 (tool_result #1), which is UNBALANCED!
        //   Must keep backing up past seq 5 (unbalanced), seq 4 (asst(2), unbalanced after 4),
        //   seq 3 (user, not answered), stopping at seq 2 (asst(0), answered & balanced)!
        //   So compacted range is [1..=2] (60 tokens), keeping the entire tool-call step [3..=7] intact!
        let surface = vec![
            sys(0),
            user(1),
            asst(2, 0),
            user(3),
            asst(4, 2),
            tool(5),
            tool(6),
            asst(7, 0),
        ];
        let priced = vec![
            PricedNode::new(s(0), 100),
            PricedNode::new(s(1), 30),
            PricedNode::new(s(2), 30),
            PricedNode::new(s(3), 20),
            PricedNode::new(s(4), 40),
            PricedNode::new(s(5), 50),
            PricedNode::new(s(6), 50),
            PricedNode::new(s(7), 30),
        ];

        let range = select_compactable_range(&surface, &priced, 80, false)
            .unwrap()
            .unwrap();
        assert_eq!(
            range,
            CompactableRange {
                start: s(1),
                end: s(2),
                tokens: 60,
            }
        );

        // Verify validate_surface_region rejects splitting the pair at [1..=5] or [4..=5] or [5..=7].
        assert_eq!(
            validate_surface_region(&surface, s(1), s(5))
                .unwrap_err()
                .code,
            ErrorCode::InvalidState
        );
        assert_eq!(
            validate_surface_region(&surface, s(5), s(7))
                .unwrap_err()
                .code,
            ErrorCode::InvalidState
        );
        // Valid balanced span [3..=6] passes!
        let valid = validate_surface_region(&surface, s(3), s(6)).unwrap();
        assert_eq!(valid.shadowed_seqs, vec![s(3), s(4), s(5), s(6)]);
    }

    #[test]
    fn select_compactable_range_keep_unread_and_checkpoint_rules() {
        // Case A: non-checkpoint user before unread tool step is considered answered by the unread assistant.
        let surface = vec![sys(0), user(1), asst(2, 1), tool(3)];
        let priced = vec![
            PricedNode::new(s(0), 50),
            PricedNode::new(s(1), 40),
            PricedNode::new(s(2), 30),
            PricedNode::new(s(3), 60),
        ];
        let range = select_compactable_range(&surface, &priced, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(
            range,
            CompactableRange {
                start: s(1),
                end: s(1),
                tokens: 40,
            }
        );

        // Case B: a compact-checkpoint right before unread step yields nothing new to compact -> None.
        let surface_cp = vec![sys(0), checkpoint(10), asst(11, 1), tool(12)];
        let priced_cp = vec![
            PricedNode::new(s(0), 50),
            PricedNode::new(s(10), 40),
            PricedNode::new(s(11), 30),
            PricedNode::new(s(12), 60),
        ];
        assert_eq!(
            select_compactable_range(&surface_cp, &priced_cp, 0, true).unwrap(),
            None
        );

        // Case C: empty assistant (is_reply=false) does not count as an answer.
        let surface_empty = vec![user(1), empty_asst(2)];
        let priced_empty = vec![PricedNode::new(s(1), 40), PricedNode::new(s(2), 10)];
        assert_eq!(
            select_compactable_range(&surface_empty, &priced_empty, 0, false).unwrap(),
            None
        );
    }

    #[test]
    fn validate_surface_region_enforces_system_head_order_and_non_monotonic_seqs() {
        // Non-monotonic surface seqs after a prior replace: [sys(0), checkpoint(50), asst(12)]
        let surface = vec![sys(0), checkpoint(50), asst(12, 0)];
        let sel = validate_surface_region(&surface, s(50), s(12)).unwrap();
        assert_eq!(sel.start, s(50));
        assert_eq!(sel.end, s(12));
        assert_eq!(sel.shadowed_seqs, vec![s(50), s(12)]);

        // Reversed position order (12 is after 50) rejected.
        assert_eq!(
            validate_surface_region(&surface, s(12), s(50))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
        // Including protected system head at index 0 rejected.
        assert_eq!(
            validate_surface_region(&surface, s(0), s(12))
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn select_oldest_to_omit_preserves_leading_checkpoint_and_tool_pairs() {
        // [checkpoint(10:100), user(11:100), asst(12, 1 call:50), tool(13:50), user(14:40), asst(15:40)]
        // fixed=20, scale=1.0, limit=250
        // Keeping checkpoint(100) + fixed(20) = 120; remaining budget for tail = 130.
        // Walking back:
        //   idx 5 asst(40) -> kept=140, total=160 <= 250 -> balanced after 4(user) -> keep_from=5
        //   idx 4 user(40) -> kept=180, total=200 <= 250 -> balanced after 3(tool) -> keep_from=4
        //   idx 3 tool(50) -> kept=230, total=250 <= 250 -> UNBALANCED after 2(asst(1)) -> keep_from stays 4!
        //   idx 2 asst(50) -> kept=280, total=300 > 250 -> break!
        // Result omits [11, 12, 13], keeping leading checkpoint(10) and [14, 15] without splitting (12, 13)!
        let selected = vec![
            checkpoint(10),
            user(11),
            asst(12, 1),
            tool(13),
            user(14),
            asst(15, 0),
        ];
        let tokens = vec![100, 100, 50, 50, 40, 40];
        let omitted = select_oldest_to_omit(&selected, &tokens, 20, 1.0, 15, 250)
            .unwrap()
            .unwrap();
        assert_eq!(omitted, vec![s(11), s(12), s(13)]);

        // When everything fits, returns None.
        assert_eq!(
            select_oldest_to_omit(&selected, &tokens, 20, 1.0, 15, 1000).unwrap(),
            None
        );
    }

    #[test]
    fn select_compactable_range_excludes_open_tool_call_and_rejects_mismatched_measurement() {
        // Open tool call at tail (seq 4 has no result yet): only [1..=2] is safe.
        let surface = vec![sys(0), user(1), asst(2, 0), user(3), asst(4, 1)];
        let priced = vec![
            PricedNode::new(s(0), 100),
            PricedNode::new(s(1), 40),
            PricedNode::new(s(2), 60),
            PricedNode::new(s(3), 20),
            PricedNode::new(s(4), 30),
        ];
        let range = select_compactable_range(&surface, &priced, 0, true)
            .unwrap()
            .unwrap();
        assert_eq!(
            range,
            CompactableRange {
                start: s(1),
                end: s(2),
                tokens: 100,
            }
        );

        // Mismatched priced_nodes seq fails closed.
        let bad_priced = vec![
            PricedNode::new(s(0), 100),
            PricedNode::new(s(999), 40),
            PricedNode::new(s(2), 60),
            PricedNode::new(s(3), 20),
            PricedNode::new(s(4), 30),
        ];
        assert_eq!(
            select_compactable_range(&surface, &bad_priced, 0, true)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );
    }
}
