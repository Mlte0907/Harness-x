//! `harness-context` — Pure-`std`, zero-I/O compaction seam, tool-pairing balance,
//! output-cap formulas, surface region selection, recent-messages dialogue quoting,
//! tool-result pruning, and pure-logic configuration validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction/src/brand.ts:4-13` (`CompactionId`)
//!   - `upstream/dsh/packages/compaction/compaction/src/checkpoint.ts:13-41`
//!     (`compactCheckpointSource`, `isCompactCheckpointSource`)
//!   - `upstream/dsh/packages/compaction/compaction/src/types.ts:17-141`
//!     (`CompactionCheckpointSource`, `compaction/start|summary|end|prune`, `CompactionResult`)
//!   - `upstream/dsh/packages/compaction/compaction/src/tool-pairing.ts:1-126`
//!     (`ToolPairingBalance`, `toolPairingBalancedBefore`, `toolPairingBalancedAfter`)
//!   - `upstream/dsh/packages/compaction/compaction/src/index.ts:24-33`
//!     (`CompactionTrigger`, `ManualCompactionErrorCode`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/output-cap.ts:1-39`
//!     (`MARGIN_TOKENS`, `MARGIN_ROOM_SHARE`, `fittedOutputCap`, `inputBudget`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/region.ts:44-50,132-232,390-416,489-536`
//!     (`selectCompactableRange`, `validateSurfaceRegion`, `inputTokens`, `oldestToOmit`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/recent-messages.ts:1-160`
//!     (`DIALOGUE_SOURCE_KINDS`, `cutMiddle`, `recentMessages`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/config.ts:21-539` & `types.ts:14-153`
//!     (12-field pure-logic subset of `resolveConfig`, `resolveQuoteTokens`, `resolveCompactSpec`)
//!   - `upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/{types,config,index}.ts`
//!     (`PRUNE_MARKER`, `DEFAULTS`, `codePointLength`, `resolveConfig`, `measureContent`,
//!     `pruneContent`, `PrunedEntry`, `PruneResult`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero I/O, zero ambient clock/fs/network/process; token estimates injected by caller)
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminated enums:
//!     `CompactionSummaryCallOrigin`, `ResolvedRetention`, `SurfaceNodeKind`, `CompactionEvent`)
//!   - `upstream/blood-guide/traps.txt:21-23` (overflow-safe `i128` cap math, UTF-8 safe `char`
//!     code-point slicing)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError`, zero message content or secrets in errors)
//! - **Deferred Scope (recorded in `docs/tasks/M2-batch9.yaml`)**:
//!   - `summarizer.ts` LLM calls & `frameSummary` / `SummaryTooLargeError`, `image-offload`,
//!     `command-compact`, `context` package, Cordis service wiring (`CompactionEngine` /
//!     `ToolResultPruner` plugin lifecycle), `compaction-basic/src/config.ts` routing/retry/override
//!     keys (`summarizationProvider`, `summarizationModel`, `maxSummaryOmissions`,
//!     `maxPressureFailures`, `maxOverflowRetries`, `modelPolicies`, `auto`, `resolveTargetPolicy`),
//!     and session log persistence / surface `replace` execution (`compactSurfaceRegion`,
//!     `pruneSession`).

#![forbid(unsafe_code)]

pub mod config;
pub mod output_cap;
pub mod pruner;
pub mod recent_messages;
pub mod region;
pub mod seam;
pub mod tool_pairing;

pub use config::{
    resolve_basic_config, resolve_basic_config_from_value, resolve_compact_spec,
    resolve_quote_tokens, BasicCompactionConfigSubset, PartialToolResultLimits,
    ResolvedBasicConfig, ResolvedCompactSpec, ResolvedRetention, BASIC_CONFIG_SUBSET_KEYS,
    DEFAULT_HEADROOM_TOKENS, DEFAULT_MIN_SUMMARY_TOKENS, DEFAULT_QUOTE_RATIO,
    DEFAULT_QUOTE_TOKENS, DEFAULT_RETAIN_RATIO, DEFAULT_SUMMARY_TOKENS,
    DEFAULT_SUMMARY_TOOL_RESULT_LIMITS, DEFAULT_THRESHOLD_RATIO,
};
pub use output_cap::{fitted_output_cap, input_budget, MARGIN_ROOM_SHARE, MARGIN_TOKENS};
pub use pruner::{
    code_point_length, measure_content, prune_content, prune_text, resolve_prune_config,
    resolve_prune_config_from_value, validate_resolved_prune_config, PruneResult, PrunedEntry,
    ResolvedPruneConfig, ToolResultPruneConfig, DEFAULT_PRUNE_HEAD_CHARS, DEFAULT_PRUNE_TAIL_CHARS,
    DEFAULT_PRUNE_THRESHOLD_CHARS, PRUNE_DEFAULTS, PRUNE_MARKER, PRUNE_MARKER_CODE_POINTS,
};
pub use recent_messages::{
    cut_middle, is_dialogue_source_kind, recent_messages, RecentMessageItem, DIALOGUE_SOURCE_KINDS,
};
pub use region::{
    estimate_request_input_tokens, select_compactable_range, select_oldest_to_omit,
    validate_surface_region, CompactableRange, PricedNode, SurfaceSelection,
};
pub use seam::{
    as_compact_checkpoint_source, compact_checkpoint_source, is_compact_checkpoint_source,
    CommandId, CompactionCheckpointSource, CompactionEndEvent, CompactionEvent, CompactionId,
    CompactionPruneEvent, CompactionResult, CompactionStartEvent, CompactionSummaryCallOrigin,
    CompactionSummaryEvent, CompactionTrigger, ManualCompactionErrorCode, MessageSource,
    SessionSeq, ShadowedRange, ToolResultLimits, COMPACT_CHECKPOINT_KIND,
};
pub use tool_pairing::{
    tool_pairing_balanced_after, tool_pairing_balanced_before, SurfaceNode, SurfaceNodeKind,
    ToolPairingBalance,
};
