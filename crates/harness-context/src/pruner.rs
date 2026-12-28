//! Deterministic, replay-safe, model-free tool-result pruning configuration and text/block pruning.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/types.ts:1-41`
//!     (`ToolResultPruneConfig`, `ResolvedConfig`, `PrunedEntry`, `PruneResult`)
//!   - `upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/config.ts:1-77`
//!     (`PRUNE_MARKER`, `DEFAULTS`, `codePointLength`, `resolveConfig`)
//!   - `upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/index.ts:62-121`
//!     (`measureContent`, `pruneContent`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure config + pure
//!     content pruning; session surface replacement & `tokenMeter` pricing deferred)
//!   - `upstream/blood-guide/traps.txt:23` (Unicode scalar-value slicing via `chars()`, never
//!     splitting multibyte UTF-8 characters)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError`, never echoing message/tool payloads)
//! - **Known Differences & Deferred Scope**:
//!   - `code_point_length` counts Unicode scalar values (`str::chars().count()`), matching JS
//!     `Array.from(text).length`; grapheme clusters may still split at `head_chars`/`tail_chars`
//!     boundaries (explicitly documented in upstream `index.ts:73-75`).
//!   - `ToolResultPruner::pruneSession` (live session surface rewrite + `compaction/prune`
//!     shadow-price append via `ctx.tokenMeter`) is deferred; `PrunedEntry` and `PruneResult`
//!     accounting structures are ported in full.

use harness_llm::ContentBlock;
use harness_settings::SettingValue;
use harness_types::{ErrorCode, HarnessError, ToolCallId};

use crate::seam::{SessionSeq, ToolResultLimits};

/// Fixed marker substituted for every removed middle span (`config.ts:7`).
pub const PRUNE_MARKER: &str = "\n\n[... tool result middle pruned ...]\n\n";

/// Unicode code-point length of [`PRUNE_MARKER`] (`39`: 35 characters between two pairs of `\n`).
pub const PRUNE_MARKER_CODE_POINTS: usize = 39;

/// Default character threshold in Unicode code points (`config.ts:11`).
pub const DEFAULT_PRUNE_THRESHOLD_CHARS: usize = 8192;

/// Default leading Unicode code points retained (`config.ts:12`).
pub const DEFAULT_PRUNE_HEAD_CHARS: usize = 4096;

/// Default trailing Unicode code points retained (`config.ts:13`).
pub const DEFAULT_PRUNE_TAIL_CHARS: usize = 1024;

/// Low-friction defaults for coding-agent tool output (`config.ts:10-14`).
pub const PRUNE_DEFAULTS: ResolvedPruneConfig = ResolvedPruneConfig {
    threshold_chars: DEFAULT_PRUNE_THRESHOLD_CHARS,
    head_chars: DEFAULT_PRUNE_HEAD_CHARS,
    tail_chars: DEFAULT_PRUNE_TAIL_CHARS,
};

const ALLOWED_PRUNE_CONFIG_KEYS: &[&str] = &["thresholdChars", "headChars", "tailChars"];

/// Character-budget policy for deterministic tool-result pruning (`types.ts:5-12`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ToolResultPruneConfig {
    /// Prune when total text exceeds this many Unicode code points. Defaults to `8192`.
    pub threshold_chars: Option<usize>,
    /// Maximum leading Unicode code points retained. Defaults to `4096`.
    pub head_chars: Option<usize>,
    /// Maximum trailing Unicode code points retained. Defaults to `1024`.
    pub tail_chars: Option<usize>,
}

/// Validated, immutable pruning configuration (`types.ts:15-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPruneConfig {
    pub threshold_chars: usize,
    pub head_chars: usize,
    pub tail_chars: usize,
}

impl ResolvedPruneConfig {
    /// Convert into shared [`ToolResultLimits`].
    pub const fn as_limits(self) -> ToolResultLimits {
        ToolResultLimits {
            threshold_chars: self.threshold_chars,
            head_chars: self.head_chars,
            tail_chars: self.tail_chars,
        }
    }
}

impl From<ResolvedPruneConfig> for ToolResultLimits {
    fn from(cfg: ResolvedPruneConfig) -> Self {
        cfg.as_limits()
    }
}

impl From<ToolResultLimits> for ResolvedPruneConfig {
    fn from(limits: ToolResultLimits) -> Self {
        Self {
            threshold_chars: limits.threshold_chars,
            head_chars: limits.head_chars,
            tail_chars: limits.tail_chars,
        }
    }
}

/// Cited source event and size accounting for one landed surface replacement (`types.ts:22-33`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedEntry {
    /// Full-fidelity tool-result event shadowed by the replacement.
    pub original_seq: SessionSeq,
    /// Newly appended pruned tool-result event.
    pub replacement_seq: SessionSeq,
    /// Tool call shared by the original and replacement.
    pub call_id: ToolCallId,
    /// Original text size in Unicode code points.
    pub chars_before: usize,
    /// Replacement text size in Unicode code points.
    pub chars_after: usize,
}

/// Aggregate outcome of one stable-surface pruning pass (`types.ts:36-41`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneResult {
    /// Replacements in the snapshotted surface order.
    pub pruned: Vec<PrunedEntry>,
    /// Total Unicode code points removed across replacements.
    pub chars_removed: usize,
}

impl PruneResult {
    /// Aggregate a list of [`PrunedEntry`] items into a [`PruneResult`].
    pub fn from_entries(pruned: Vec<PrunedEntry>) -> Self {
        let chars_removed = pruned.iter().fold(0usize, |acc, entry| {
            acc.saturating_add(entry.chars_before.saturating_sub(entry.chars_after))
        });
        Self {
            pruned,
            chars_removed,
        }
    }
}

/// Count Unicode code points (scalar values) without splitting UTF-8 sequences or surrogate pairs.
///
/// Mirrors `codePointLength` (`upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/config.ts:27-29`).
/// Note: counts Unicode code points (`str::chars().count()`), NOT extended grapheme clusters;
/// grapheme clusters (such as ZWJ emoji sequences or combining accents) may still split at
/// `head_chars` / `tail_chars` boundaries, matching upstream `index.ts:73-75`.
pub fn code_point_length(text: &str) -> usize {
    text.chars().count()
}

/// Validate and resolve typed pruning budgets.
///
/// Mirrors `resolveConfig` (`config.ts:36-65`):
/// - Applies defaults (`8192 / 4096 / 1024`) for `None` fields.
/// - Requires `threshold_chars >= 1`.
/// - Requires `head_chars + code_point_length(PRUNE_MARKER) + tail_chars <= threshold_chars`.
pub fn resolve_prune_config(
    config: &ToolResultPruneConfig,
) -> Result<ResolvedPruneConfig, HarnessError> {
    let resolved = ResolvedPruneConfig {
        threshold_chars: config.threshold_chars.unwrap_or(PRUNE_DEFAULTS.threshold_chars),
        head_chars: config.head_chars.unwrap_or(PRUNE_DEFAULTS.head_chars),
        tail_chars: config.tail_chars.unwrap_or(PRUNE_DEFAULTS.tail_chars),
    };
    validate_resolved_prune_config(resolved)?;
    Ok(resolved)
}

/// Validate an already-constructed [`ResolvedPruneConfig`] (or [`ToolResultLimits`]).
pub fn validate_resolved_prune_config(config: ResolvedPruneConfig) -> Result<(), HarnessError> {
    if config.threshold_chars == 0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "thresholdChars to be a positive integer (>= 1)",
            "thresholdChars=0",
            "harness-context::pruner::resolve_prune_config (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:50,67-71)",
            "set thresholdChars >= 1 (default 8192)",
        ));
    }
    let marker_len = code_point_length(PRUNE_MARKER);
    let emitted = config
        .head_chars
        .checked_add(marker_len)
        .and_then(|v| v.checked_add(config.tail_chars));
    match emitted {
        Some(emitted_chars) if emitted_chars <= config.threshold_chars => Ok(()),
        Some(emitted_chars) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "headChars + marker({marker_len}) + tailChars <= thresholdChars ({})",
                config.threshold_chars
            ),
            format!("emittedChars={emitted_chars}"),
            "harness-context::pruner::resolve_prune_config (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:54-62)",
            "reduce headChars or tailChars, or raise thresholdChars to at least headChars + 39 + tailChars",
        )),
        None => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "headChars + marker + tailChars within usize bounds",
            "integer overflow",
            "harness-context::pruner::resolve_prune_config (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:54-62)",
            "use smaller headChars and tailChars values that sum within thresholdChars",
        )),
    }
}

/// Resolve and validate pruning budgets from an untrusted [`SettingValue`] JSON object.
///
/// Mirrors `resolveConfig` (`config.ts:36-77`), failing closed on non-objects, unknown keys,
/// non-integer types, negative integers, `thresholdChars <= 0`, and budget overflow.
pub fn resolve_prune_config_from_value(
    value: &SettingValue,
) -> Result<ResolvedPruneConfig, HarnessError> {
    let map = value.as_object().ok_or_else(|| {
        HarnessError::new(
            ErrorCode::InvalidInput,
            "JSON object for ToolResultPruneConfig",
            format!("value of kind {}", value.kind_name()),
            "harness-context::pruner::resolve_prune_config_from_value (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:36-43)",
            "pass a JSON object with optional keys thresholdChars, headChars, tailChars",
        )
    })?;

    for key in map.keys() {
        if !ALLOWED_PRUNE_CONFIG_KEYS.contains(&key.as_str()) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "allowed ToolResultPruneConfig key (thresholdChars, headChars, tailChars)",
                format!("unknown key `{key}`"),
                "harness-context::pruner::resolve_prune_config_from_value (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:37-43)",
                "remove unknown keys from ToolResultPruneConfig",
            ));
        }
    }

    let threshold_chars = match map.get("thresholdChars") {
        Some(v) => Some(parse_positive_usize("thresholdChars", v)?),
        None => None,
    };
    let head_chars = match map.get("headChars") {
        Some(v) => Some(parse_non_negative_usize("headChars", v)?),
        None => None,
    };
    let tail_chars = match map.get("tailChars") {
        Some(v) => Some(parse_non_negative_usize("tailChars", v)?),
        None => None,
    };

    resolve_prune_config(&ToolResultPruneConfig {
        threshold_chars,
        head_chars,
        tail_chars,
    })
}

fn parse_positive_usize(field: &str, value: &SettingValue) -> Result<usize, HarnessError> {
    match value {
        SettingValue::Int(n) if *n > 0 => usize::try_from(*n).map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                format!("{field} within usize range"),
                format!("{field}={n}"),
                "harness-context::pruner::parse_positive_usize",
                format!("provide a positive integer for {field}"),
            )
        }),
        SettingValue::Int(n) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("{field} to be a positive integer (>= 1)"),
            format!("{field}={n}"),
            "harness-context::pruner::parse_positive_usize (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:67-71)",
            format!("set {field} to an integer >= 1"),
        )),
        other => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("positive integer for {field}"),
            format!("{field} has kind {}", other.kind_name()),
            "harness-context::pruner::parse_positive_usize (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:67-71)",
            format!("set {field} to an integer >= 1"),
        )),
    }
}

fn parse_non_negative_usize(field: &str, value: &SettingValue) -> Result<usize, HarnessError> {
    match value {
        SettingValue::Int(n) if *n >= 0 => usize::try_from(*n).map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                format!("{field} within usize range"),
                format!("{field}={n}"),
                "harness-context::pruner::parse_non_negative_usize",
                format!("provide a non-negative integer for {field}"),
            )
        }),
        SettingValue::Int(n) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("{field} to be a non-negative integer (>= 0)"),
            format!("{field}={n}"),
            "harness-context::pruner::parse_non_negative_usize (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:73-77)",
            format!("set {field} to an integer >= 0"),
        )),
        other => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("non-negative integer for {field}"),
            format!("{field} has kind {}", other.kind_name()),
            "harness-context::pruner::parse_non_negative_usize (upstream: packages/compaction/compaction-tool-result-pruner/src/config.ts:73-77)",
            format!("set {field} to an integer >= 0"),
        )),
    }
}

/// Measure text content across blocks in Unicode code points; non-text blocks cost zero.
///
/// Mirrors `ToolResultPruner::measureContent`
/// (`upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/index.ts:62-68`).
pub fn measure_content(blocks: &[ContentBlock]) -> usize {
    blocks.iter().fold(0usize, |acc, block| match block {
        ContentBlock::Text { text } => acc.saturating_add(code_point_length(text)),
        ContentBlock::Reasoning { .. }
        | ContentBlock::ToolUse { .. }
        | ContentBlock::ToolResult { .. } => acc,
    })
}

/// Prune a single text string by Unicode code points when its length exceeds `config.threshold_chars`.
///
/// Returns `Ok(None)` when `code_point_length(text) <= config.threshold_chars`, otherwise
/// `Ok(Some(head + PRUNE_MARKER + tail))`. Never splits a multibyte UTF-8 scalar value.
pub fn prune_text(
    text: &str,
    config: &ResolvedPruneConfig,
) -> Result<Option<String>, HarnessError> {
    validate_resolved_prune_config(*config)?;
    let total = code_point_length(text);
    if total <= config.threshold_chars {
        return Ok(None);
    }
    let points: Vec<char> = text.chars().collect();
    let head: String = points[..config.head_chars].iter().collect();
    let tail_start = total - config.tail_chars;
    let tail: String = points[tail_start..].iter().collect();
    let mut out = String::with_capacity(head.len() + PRUNE_MARKER.len() + tail.len());
    out.push_str(&head);
    out.push_str(PRUNE_MARKER);
    out.push_str(&tail);
    Ok(Some(out))
}

/// Replace an over-budget text middle across content blocks while retaining non-text block order.
///
/// Mirrors `ToolResultPruner::pruneContent`
/// (`upstream/dsh/packages/compaction/compaction-tool-result-pruner/src/index.ts:79-121`):
/// - Validates `config` before pruning.
/// - Returns `Ok(None)` when `measure_content(blocks) <= config.threshold_chars`.
/// - Slices text strictly by Unicode code points (`char`), inserting [`PRUNE_MARKER`] once at
///   the first text block intersecting the removed span `[head_chars, total_chars - tail_chars)`.
/// - Drops text blocks that become empty after slicing; keeps non-text blocks intact in order.
pub fn prune_content(
    blocks: &[ContentBlock],
    config: &ResolvedPruneConfig,
) -> Result<Option<Vec<ContentBlock>>, HarnessError> {
    validate_resolved_prune_config(*config)?;
    let total_chars = measure_content(blocks);
    if total_chars <= config.threshold_chars {
        return Ok(None);
    }

    let removed_start = config.head_chars;
    let removed_end = total_chars - config.tail_chars;
    let mut pruned: Vec<ContentBlock> = Vec::with_capacity(blocks.len());
    let mut consumed: usize = 0;
    let mut marker_inserted = false;

    for block in blocks {
        let ContentBlock::Text { text } = block else {
            pruned.push(block.clone());
            continue;
        };

        let points: Vec<char> = text.chars().collect();
        let block_start = consumed;
        let block_end = block_start + points.len();
        let head_end = points
            .len()
            .min(removed_start.saturating_sub(block_start));
        let tail_start = points
            .len()
            .min(removed_end.saturating_sub(block_start));
        let intersects_removed = block_start < removed_end && block_end > removed_start;
        let marker = if intersects_removed && !marker_inserted {
            marker_inserted = true;
            PRUNE_MARKER
        } else {
            ""
        };

        let mut next_text = String::new();
        for ch in &points[..head_end] {
            next_text.push(*ch);
        }
        next_text.push_str(marker);
        for ch in &points[tail_start..] {
            next_text.push(*ch);
        }
        if !next_text.is_empty() {
            pruned.push(ContentBlock::Text { text: next_text });
        }
        consumed = block_end;
    }

    if !marker_inserted {
        return Err(HarnessError::new(
            ErrorCode::InvalidState,
            "removed text span intersecting at least one text block",
            "marker not inserted",
            "harness-context::pruner::prune_content (upstream: packages/compaction/compaction-tool-result-pruner/src/index.ts:115)",
            "ensure blocks contain text exceeding thresholdChars",
        ));
    }

    let chars_after = measure_content(&pruned);
    if chars_after > config.threshold_chars || chars_after >= total_chars {
        return Err(HarnessError::new(
            ErrorCode::InvalidState,
            format!(
                "pruned length <= thresholdChars ({}) and < totalChars ({total_chars})",
                config.threshold_chars
            ),
            format!("charsAfter={chars_after}"),
            "harness-context::pruner::prune_content (upstream: packages/compaction/compaction-tool-result-pruner/src/index.ts:117-120)",
            "check ToolResultPruneConfig invariants",
        ));
    }
    Ok(Some(pruned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_length_and_defaults_match_upstream() {
        assert_eq!(PRUNE_MARKER, "\n\n[... tool result middle pruned ...]\n\n");
        assert_eq!(code_point_length(PRUNE_MARKER), PRUNE_MARKER_CODE_POINTS);
        assert_eq!(PRUNE_MARKER_CODE_POINTS, 39);
        let cfg = resolve_prune_config(&ToolResultPruneConfig::default()).unwrap();
        assert_eq!(cfg, PRUNE_DEFAULTS);
        assert_eq!(cfg.threshold_chars, 8192);
        assert_eq!(cfg.head_chars, 4096);
        assert_eq!(cfg.tail_chars, 1024);
    }

    #[test]
    fn resolve_prune_config_from_value_validates_and_rejects_malformed() {
        // Exact boundary: head(10) + marker(39) + tail(11) == threshold(60) succeeds.
        let ok_val = SettingValue::from_json_str(
            r#"{"thresholdChars":60,"headChars":10,"tailChars":11}"#,
        )
        .unwrap();
        let cfg = resolve_prune_config_from_value(&ok_val).unwrap();
        assert_eq!(
            cfg,
            ResolvedPruneConfig {
                threshold_chars: 60,
                head_chars: 10,
                tail_chars: 11,
            }
        );

        // head + marker + tail == 61 > threshold 60 fails.
        let over_val = SettingValue::from_json_str(
            r#"{"thresholdChars":60,"headChars":10,"tailChars":12}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_prune_config_from_value(&over_val).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Unknown key fails closed.
        let unknown = SettingValue::from_json_str(r#"{"thresholdChars":100,"extra":1}"#).unwrap();
        let err = resolve_prune_config_from_value(&unknown).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.found.contains("extra"));

        // thresholdChars = 0 fails.
        let zero_th = SettingValue::from_json_str(r#"{"thresholdChars":0,"headChars":0,"tailChars":0}"#).unwrap();
        assert_eq!(
            resolve_prune_config_from_value(&zero_th).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Negative headChars fails.
        let neg_head = SettingValue::from_json_str(r#"{"headChars":-1}"#).unwrap();
        assert_eq!(
            resolve_prune_config_from_value(&neg_head).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Float / string types fail closed without echoing raw string secret.
        let float_val = SettingValue::from_json_str(r#"{"thresholdChars":100.5}"#).unwrap();
        assert_eq!(
            resolve_prune_config_from_value(&float_val).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let str_val = SettingValue::from_json_str(r#"{"headChars":"sk-secret-value"}"#).unwrap();
        let str_err = resolve_prune_config_from_value(&str_val).unwrap_err();
        assert_eq!(str_err.code, ErrorCode::InvalidInput);
        assert!(!str_err.to_string().contains("sk-secret-value"));
    }

    #[test]
    fn prune_text_and_content_threshold_boundaries_and_multibyte_unicode() {
        let cfg = resolve_prune_config(&ToolResultPruneConfig {
            threshold_chars: Some(50),
            head_chars: Some(6),
            tail_chars: Some(5),
        })
        .unwrap();

        // Exact threshold (50 Unicode code points of 4-byte emoji): NOT pruned!
        let exact = "😀".repeat(50);
        assert_eq!(code_point_length(&exact), 50);
        assert!(exact.len() == 200); // 4 bytes per char
        assert_eq!(prune_text(&exact, &cfg).unwrap(), None);
        assert_eq!(
            prune_content(&[ContentBlock::text(exact)], &cfg).unwrap(),
            None
        );

        // Threshold + 1 (51 code points with mixed ASCII, CJK, and emoji): PRUNED cleanly!
        let over = format!("{}中{}", "😀".repeat(25), "界".repeat(25));
        assert_eq!(code_point_length(&over), 51);
        let pruned_str = prune_text(&over, &cfg).unwrap().unwrap();
        assert_eq!(
            pruned_str,
            format!("{}{}{}", "😀".repeat(6), PRUNE_MARKER, "界".repeat(5))
        );
        assert_eq!(code_point_length(&pruned_str), 6 + 39 + 5);

        // Multi-block content preserves non-text blocks and inserts marker once.
        let blocks = vec![
            ContentBlock::reasoning("keep-reasoning"),
            ContentBlock::text("ABCDEF1234567890"), // 16 chars
            ContentBlock::text("middle-removed-middle-removed"), // 29 chars
            ContentBlock::text("ZZZZZ98765"),       // 10 chars -> total = 55 > 50
        ];
        let pruned_blocks = prune_content(&blocks, &cfg).unwrap().unwrap();
        assert_eq!(pruned_blocks[0], ContentBlock::reasoning("keep-reasoning"));
        let joined: String = pruned_blocks
            .iter()
            .filter_map(ContentBlock::as_text)
            .collect();
        assert_eq!(joined, format!("ABCDEF{PRUNE_MARKER}98765"));
        assert_eq!(measure_content(&pruned_blocks), 50);
    }

    #[test]
    fn prune_zero_head_and_zero_tail_and_result_accounting() {
        let cfg = resolve_prune_config(&ToolResultPruneConfig {
            threshold_chars: Some(39),
            head_chars: Some(0),
            tail_chars: Some(0),
        })
        .unwrap();
        let text = "x".repeat(40);
        let pruned = prune_text(&text, &cfg).unwrap().unwrap();
        assert_eq!(pruned, PRUNE_MARKER);

        let result = PruneResult::from_entries(vec![
            PrunedEntry {
                original_seq: SessionSeq::new(4),
                replacement_seq: SessionSeq::new(7),
                call_id: ToolCallId::new("call-1").unwrap(),
                chars_before: 10_000,
                chars_after: 5_159,
            },
            PrunedEntry {
                original_seq: SessionSeq::new(9),
                replacement_seq: SessionSeq::new(11),
                call_id: ToolCallId::new("call-2").unwrap(),
                chars_before: 9_000,
                chars_after: 5_159,
            },
        ]);
        assert_eq!(result.pruned.len(), 2);
        assert_eq!(result.chars_removed, (10_000 - 5_159) + (9_000 - 5_159));
    }

    #[test]
    fn prune_content_handles_cross_block_head_and_tail_boundaries() {
        let cfg = resolve_prune_config(&ToolResultPruneConfig {
            threshold_chars: Some(45),
            head_chars: Some(4),
            tail_chars: Some(2),
        })
        .unwrap();
        // Block 0: 2 chars ("AB"), Block 1: 42 chars ("CD" + 39x + "Y"), Block 2: 2 chars ("Z!") -> total 46 > 45.
        // head(4) = "AB" + "CD", tail(2) = "Z!" (entirely in Block 2), marker inserted once in Block 1!
        let blocks = vec![
            ContentBlock::text("AB"),
            ContentBlock::text(format!("CD{}Y", "x".repeat(39))),
            ContentBlock::text("Z!"),
        ];
        let pruned = prune_content(&blocks, &cfg).unwrap().unwrap();
        assert_eq!(pruned.len(), 3);
        assert_eq!(pruned[0], ContentBlock::text("AB"));
        assert_eq!(pruned[1], ContentBlock::text(format!("CD{PRUNE_MARKER}")));
        assert_eq!(pruned[2], ContentBlock::text("Z!"));
        assert_eq!(measure_content(&pruned), 4 + 39 + 2);
    }
}
