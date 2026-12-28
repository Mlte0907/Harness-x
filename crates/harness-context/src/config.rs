//! Pure-logic configuration subset validation and capacity scaling for `compaction-basic`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/types.ts:14-153`
//!     (`CompactionPolicyConfig`, `ToolResultLimits`, `ResolvedRetention`, `ResolvedCompactSpec`)
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/config.ts:21-539`
//!     (default constants, `resolveConfig`, `resolveCompactSpec`, `resolveQuoteTokens`,
//!     validation helpers)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (`ResolvedRetention` enum makes `retainRatio` vs
//!     `retainTokens` mutual exclusion unrepresentable after validation)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure validation,
//!     zero I/O)
//!   - `AGENTS.md` §6 (fail-closed structured five-field `HarnessError`, never echoing raw string
//!     config values)
//! - **Subset boundary (explicitly documented; NOT full 539-line `config.ts`)**:
//!   - Implemented fields (12 pure-logic keys): `thresholdRatio`, `headroomTokens`, `retainTail`,
//!     `retainRatio`, `retainTokens`, `quoteRatio`, `quoteTokens`, `quoteBeforeSummary`,
//!     `includeFailedToolCalls`, `maxTokens`, `minSummaryTokens`, `summaryToolResultLimits`.
//!   - Deferred fields (7 keys — fail-closed rejected as unsupported/unknown in this subset parser
//!     and recorded in `docs/tasks/M2-batch9.yaml`): `summarizationProvider`, `summarizationModel`,
//!     `maxSummaryOmissions`, `maxPressureFailures`, `maxOverflowRetries`, `modelPolicies`, `auto`
//!     (and `resolveTargetPolicy`).

use harness_settings::SettingValue;
use harness_types::{ErrorCode, HarnessError};

use crate::output_cap::fitted_output_cap;
use crate::pruner::{PRUNE_MARKER_CODE_POINTS, ResolvedPruneConfig, validate_resolved_prune_config};
use crate::seam::ToolResultLimits;

/// Default request-pressure fraction (`config.ts:22`).
pub const DEFAULT_THRESHOLD_RATIO: f64 = 0.9;

/// Default tokens of the context window the pressure trigger keeps free (`config.ts:25`).
pub const DEFAULT_HEADROOM_TOKENS: u64 = 32_768;

/// Default summary output cap when neither `maxTokens` nor `headroomTokens` is configured (`config.ts:28`).
pub const DEFAULT_SUMMARY_TOKENS: u64 = 65_536;

/// Default verbatim-tail retention fraction (`config.ts:31`).
pub const DEFAULT_RETAIN_RATIO: f64 = 0.16;

/// Default window fraction capping a checkpoint's recent dialogue (`config.ts:34`).
pub const DEFAULT_QUOTE_RATIO: f64 = 0.16;

/// Default absolute cap on quoted recent dialogue (`config.ts:37`).
pub const DEFAULT_QUOTE_TOKENS: u64 = 32_768;

/// Default smallest acceptable summary output cap (`config.ts:39`).
pub const DEFAULT_MIN_SUMMARY_TOKENS: u64 = 16_384;

/// Default tool-result shortening budgets for checkpoints and summary requests (`config.ts:40`).
pub const DEFAULT_SUMMARY_TOOL_RESULT_LIMITS: ToolResultLimits = ToolResultLimits {
    threshold_chars: 2048,
    head_chars: 1536,
    tail_chars: 448,
};

/// Exact key set accepted by the pure-logic config subset parser.
pub const BASIC_CONFIG_SUBSET_KEYS: &[&str] = &[
    "thresholdRatio",
    "headroomTokens",
    "retainTail",
    "retainRatio",
    "retainTokens",
    "quoteRatio",
    "quoteTokens",
    "quoteBeforeSummary",
    "includeFailedToolCalls",
    "maxTokens",
    "minSummaryTokens",
    "summaryToolResultLimits",
];

const TOOL_RESULT_LIMITS_KEYS: &[&str] = &["thresholdChars", "headChars", "tailChars"];

/// Partial override for `summaryToolResultLimits` (`types.ts:62`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PartialToolResultLimits {
    pub threshold_chars: Option<usize>,
    pub head_chars: Option<usize>,
    pub tail_chars: Option<usize>,
}

/// Raw configuration subset for pure-logic compaction policy resolution.
///
/// Covers the 12 pure-logic fields from `CompactionPolicyConfig` (`types.ts:14-64`).
/// Routing/retry/Cordis fields (`summarizationProvider`, `summarizationModel`,
/// `maxSummaryOmissions`, `maxPressureFailures`, `maxOverflowRetries`, `modelPolicies`, `auto`)
/// are deferred to the summarizer / plugin batch.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BasicCompactionConfigSubset {
    pub threshold_ratio: Option<f64>,
    pub headroom_tokens: Option<u64>,
    pub retain_tail: Option<bool>,
    pub retain_ratio: Option<f64>,
    pub retain_tokens: Option<u64>,
    pub quote_ratio: Option<f64>,
    pub quote_tokens: Option<u64>,
    pub quote_before_summary: Option<bool>,
    pub include_failed_tool_calls: Option<bool>,
    pub max_tokens: Option<u64>,
    pub min_summary_tokens: Option<u64>,
    pub summary_tool_result_limits: Option<PartialToolResultLimits>,
}

/// Exactly one validated retention form (`types.ts:98-100`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ResolvedRetention {
    Ratio(f64),
    Tokens(u64),
}

/// Validated immutable pure-logic compaction policy before model-capacity scaling.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedBasicConfig {
    pub threshold_ratio: f64,
    pub headroom_tokens: u64,
    pub retain_tail: bool,
    pub retention: ResolvedRetention,
    pub quote_ratio: f64,
    pub quote_tokens: u64,
    pub quote_before_summary: bool,
    pub include_failed_tool_calls: bool,
    pub max_tokens: u64,
    pub min_summary_tokens: u64,
    pub summary_tool_result_limits: ToolResultLimits,
}

/// Concrete pressure, retention, and recent-dialogue budgets scaled to one model's `context_window`.
///
/// Mirrors `ResolvedCompactSpec` pure-logic subset (`types.ts:137-153`, `config.ts:224-309`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedCompactSpec {
    pub context_window: u64,
    pub threshold_ratio: f64,
    pub threshold_tokens: u64,
    pub retain_tail: bool,
    pub retain_tokens: u64,
    pub quote_tokens: u64,
    pub quote_before_summary: bool,
    pub include_failed_tool_calls: bool,
    pub max_tokens: u64,
    pub min_summary_tokens: u64,
    pub summary_tool_result_limits: ToolResultLimits,
}

/// Resolve and validate the typed pure-logic configuration subset.
///
/// Mirrors `resolveConfig` (`upstream/dsh/packages/compaction/compaction-basic/src/config.ts:102-171`)
/// for the 12 pure-logic fields.
pub fn resolve_basic_config(
    config: &BasicCompactionConfigSubset,
) -> Result<ResolvedBasicConfig, HarnessError> {
    if let Some(ratio) = config.threshold_ratio {
        validate_ratio("thresholdRatio", ratio)?;
    }
    if let Some(ratio) = config.retain_ratio {
        validate_ratio("retainRatio", ratio)?;
    }
    if config.retain_ratio.is_some() && config.retain_tokens.is_some() {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "at most one of retainRatio or retainTokens",
            "both retainRatio and retainTokens specified",
            "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:436-438)",
            "specify either retainRatio or retainTokens, not both",
        ));
    }
    if let Some(ratio) = config.quote_ratio {
        validate_ratio("quoteRatio", ratio)?;
    }
    if let Some(max_tokens) = config.max_tokens {
        if max_tokens == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "maxTokens to be a positive integer (>= 1)",
                "maxTokens=0",
                "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:443)",
                "set maxTokens >= 1 or omit it",
            ));
        }
    }
    if let Some(min_summary) = config.min_summary_tokens {
        if min_summary == 0 {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "minSummaryTokens to be a positive integer (>= 1)",
                "minSummaryTokens=0",
                "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:444)",
                "set minSummaryTokens >= 1 or omit it",
            ));
        }
    }

    let headroom_tokens = config.headroom_tokens.unwrap_or(DEFAULT_HEADROOM_TOKENS);
    let max_tokens = config
        .max_tokens
        .or(config.headroom_tokens)
        .unwrap_or(DEFAULT_SUMMARY_TOKENS);
    if max_tokens == 0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "resolved maxTokens (explicit or inherited from headroomTokens) >= 1",
            "maxTokens=0",
            "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:110-111)",
            "set an explicit positive maxTokens when headroomTokens is 0",
        ));
    }

    let threshold_ratio = config.threshold_ratio.unwrap_or(DEFAULT_THRESHOLD_RATIO);
    let retain_tail = config.retain_tail.unwrap_or(false);
    let retention = match (config.retain_tokens, config.retain_ratio) {
        (Some(tokens), None) => ResolvedRetention::Tokens(tokens),
        (None, Some(ratio)) => ResolvedRetention::Ratio(ratio),
        (None, None) => ResolvedRetention::Ratio(DEFAULT_RETAIN_RATIO),
        (Some(_), Some(_)) => unreachable!("mutual exclusion validated above"),
    };

    if retain_tail {
        if let ResolvedRetention::Ratio(retain_ratio) = retention {
            if retain_ratio >= threshold_ratio {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    format!("retainRatio < resolved thresholdRatio ({threshold_ratio})"),
                    format!("retainRatio={retain_ratio}"),
                    "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:342-352)",
                    "lower retainRatio below thresholdRatio or raise thresholdRatio",
                ));
            }
        }
    }

    let min_summary_tokens = match config.min_summary_tokens {
        None => DEFAULT_MIN_SUMMARY_TOKENS.min(max_tokens),
        Some(configured) if configured > max_tokens => {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("minSummaryTokens <= maxTokens ({max_tokens})"),
                format!("minSummaryTokens={configured}"),
                "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:369-377)",
                "lower minSummaryTokens or raise maxTokens",
            ));
        }
        Some(configured) => configured,
    };

    let summary_tool_result_limits = merge_tool_result_limits(
        DEFAULT_SUMMARY_TOOL_RESULT_LIMITS,
        config.summary_tool_result_limits,
    );
    validate_resolved_prune_config(ResolvedPruneConfig::from(summary_tool_result_limits))
        .map_err(|_| {
            let emitted = summary_tool_result_limits
                .head_chars
                .saturating_add(PRUNE_MARKER_CODE_POINTS)
                .saturating_add(summary_tool_result_limits.tail_chars);
            HarnessError::new(
                ErrorCode::InvalidInput,
                format!(
                    "summaryToolResultLimits with thresholdChars >= 1 and headChars + {PRUNE_MARKER_CODE_POINTS} + tailChars <= thresholdChars ({})",
                    summary_tool_result_limits.threshold_chars
                ),
                format!(
                    "thresholdChars={}, headChars={}, tailChars={}, emitted={emitted}",
                    summary_tool_result_limits.threshold_chars,
                    summary_tool_result_limits.head_chars,
                    summary_tool_result_limits.tail_chars
                ),
                "harness-context::config::resolve_basic_config (upstream: packages/compaction/compaction-basic/src/config.ts:498-506)",
                "adjust summaryToolResultLimits so thresholdChars >= 1 and headChars + 39 + tailChars <= thresholdChars",
            )
        })?;

    Ok(ResolvedBasicConfig {
        threshold_ratio,
        headroom_tokens,
        retain_tail,
        retention,
        quote_ratio: config.quote_ratio.unwrap_or(DEFAULT_QUOTE_RATIO),
        quote_tokens: config.quote_tokens.unwrap_or(DEFAULT_QUOTE_TOKENS),
        quote_before_summary: config.quote_before_summary.unwrap_or(false),
        include_failed_tool_calls: config.include_failed_tool_calls.unwrap_or(false),
        max_tokens,
        min_summary_tokens,
        summary_tool_result_limits,
    })
}

/// Resolve and validate the pure-logic config subset from an untrusted [`SettingValue`] object.
///
/// Fails closed on non-objects, unknown or deferred keys, wrong JSON value kinds, non-integer
/// numbers for integer fields, negative integers, non-finite/out-of-range ratios, and invalid
/// cross-field constraints.
pub fn resolve_basic_config_from_value(
    value: &SettingValue,
) -> Result<ResolvedBasicConfig, HarnessError> {
    let map = value.as_object().ok_or_else(|| {
        HarnessError::new(
            ErrorCode::InvalidInput,
            "JSON object for BasicCompactionConfigSubset",
            format!("value of kind {}", value.kind_name()),
            "harness-context::config::resolve_basic_config_from_value (upstream: packages/compaction/compaction-basic/src/config.ts:102-104)",
            "pass a JSON object containing supported BasicCompactionConfig subset keys",
        )
    })?;

    for key in map.keys() {
        if !BASIC_CONFIG_SUBSET_KEYS.contains(&key.as_str()) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "supported BasicCompactionConfigSubset key",
                format!("unknown or deferred key `{key}`"),
                "harness-context::config::resolve_basic_config_from_value (upstream: packages/compaction/compaction-basic/src/config.ts:487-491)",
                "remove unsupported keys; only the 12 pure-logic keys are accepted in this subset",
            ));
        }
    }

    let threshold_ratio = map
        .get("thresholdRatio")
        .map(|v| parse_ratio("thresholdRatio", v))
        .transpose()?;
    let headroom_tokens = map
        .get("headroomTokens")
        .map(|v| parse_non_negative_u64("headroomTokens", v))
        .transpose()?;
    let retain_tail = map
        .get("retainTail")
        .map(|v| parse_bool("retainTail", v))
        .transpose()?;
    let retain_ratio = map
        .get("retainRatio")
        .map(|v| parse_ratio("retainRatio", v))
        .transpose()?;
    let retain_tokens = map
        .get("retainTokens")
        .map(|v| parse_non_negative_u64("retainTokens", v))
        .transpose()?;
    let quote_ratio = map
        .get("quoteRatio")
        .map(|v| parse_ratio("quoteRatio", v))
        .transpose()?;
    let quote_tokens = map
        .get("quoteTokens")
        .map(|v| parse_non_negative_u64("quoteTokens", v))
        .transpose()?;
    let quote_before_summary = map
        .get("quoteBeforeSummary")
        .map(|v| parse_bool("quoteBeforeSummary", v))
        .transpose()?;
    let include_failed_tool_calls = map
        .get("includeFailedToolCalls")
        .map(|v| parse_bool("includeFailedToolCalls", v))
        .transpose()?;
    let max_tokens = map
        .get("maxTokens")
        .map(|v| parse_positive_u64("maxTokens", v))
        .transpose()?;
    let min_summary_tokens = map
        .get("minSummaryTokens")
        .map(|v| parse_positive_u64("minSummaryTokens", v))
        .transpose()?;
    let summary_tool_result_limits = map
        .get("summaryToolResultLimits")
        .map(parse_partial_tool_result_limits)
        .transpose()?;

    resolve_basic_config(&BasicCompactionConfigSubset {
        threshold_ratio,
        headroom_tokens,
        retain_tail,
        retain_ratio,
        retain_tokens,
        quote_ratio,
        quote_tokens,
        quote_before_summary,
        include_failed_tool_calls,
        max_tokens,
        min_summary_tokens,
        summary_tool_result_limits,
    })
}

/// Scale the recent-dialogue caps to one context window (`config.ts:360-367`).
///
/// Returns `0` when `retain_tail == true`, `quote_tokens` when `context_window` is `None`,
/// or `min(quote_tokens, floor(context_window * quote_ratio))`.
pub fn resolve_quote_tokens(
    retain_tail: bool,
    quote_ratio: f64,
    quote_tokens: u64,
    context_window: Option<u64>,
) -> u64 {
    if retain_tail {
        return 0;
    }
    match context_window {
        None => quote_tokens,
        Some(window) => {
            let scaled = ((window as f64) * quote_ratio).floor();
            if !scaled.is_finite() || scaled <= 0.0 {
                0
            } else if scaled >= u64::MAX as f64 {
                quote_tokens
            } else {
                quote_tokens.min(scaled as u64)
            }
        }
    }
}

/// Scale one validated pure-logic policy into concrete token budgets for `context_window`.
///
/// Mirrors `resolveCompactSpec`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/config.ts:224-309`) for the single-model
/// case (no separate `summarizationProvider`).
pub fn resolve_compact_spec(
    policy: &ResolvedBasicConfig,
    context_window: u64,
    reserved_completion_tokens: u64,
) -> Result<ResolvedCompactSpec, HarnessError> {
    if context_window == 0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "contextWindow to be a positive integer (>= 1)",
            "contextWindow=0",
            "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:230-235)",
            "provide a positive model contextWindow",
        ));
    }

    let Some(pressure_budget_tokens) = context_window.checked_sub(policy.headroom_tokens) else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("contextWindow > headroomTokens ({})", policy.headroom_tokens),
            format!(
                "contextWindow={context_window}, headroomTokens={}",
                policy.headroom_tokens
            ),
            "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:243-250)",
            "reduce headroomTokens or use a model with a larger contextWindow",
        ));
    };
    if pressure_budget_tokens == 0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("contextWindow > headroomTokens ({})", policy.headroom_tokens),
            format!(
                "contextWindow={context_window}, headroomTokens={} (0 pressure budget)",
                policy.headroom_tokens
            ),
            "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:243-250)",
            "reduce headroomTokens or use a model with a larger contextWindow",
        ));
    }

    let ratio_threshold = ((context_window as f64) * policy.threshold_ratio).floor() as u64;
    let threshold_tokens = ratio_threshold.min(pressure_budget_tokens);

    let summary_tokens = fitted_output_cap(policy.max_tokens, context_window, threshold_tokens);
    if summary_tokens < policy.min_summary_tokens as i64 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "fitted_output_cap(maxTokens={}, contextWindow={context_window}, thresholdTokens={threshold_tokens}) >= minSummaryTokens ({})",
                policy.max_tokens, policy.min_summary_tokens
            ),
            format!("summaryTokens={summary_tokens}"),
            "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:255-266)",
            "raise headroomTokens, lower thresholdRatio, or lower minSummaryTokens",
        ));
    }

    let retain_tokens = if policy.retain_tail {
        let computed = match policy.retention {
            ResolvedRetention::Tokens(t) => t,
            ResolvedRetention::Ratio(r) => {
                let Some(message_budget) = context_window.checked_sub(reserved_completion_tokens)
                else {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("contextWindow > reservedCompletionTokens ({reserved_completion_tokens})"),
                        format!(
                            "contextWindow={context_window}, reservedCompletionTokens={reserved_completion_tokens}"
                        ),
                        "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:270-279)",
                        "configure contextWindow above reservedCompletionTokens or set retainTokens",
                    ));
                };
                if message_budget == 0 {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        "positive message budget (contextWindow - reservedCompletionTokens > 0)",
                        "messageBudgetTokens=0",
                        "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:270-279)",
                        "configure contextWindow above reservedCompletionTokens or set retainTokens",
                    ));
                }
                ((message_budget as f64) * r).floor() as u64
            }
        };
        if computed >= threshold_tokens {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("retainTokens < thresholdTokens ({threshold_tokens})"),
                format!("retainTokens={computed}"),
                "harness-context::config::resolve_compact_spec (upstream: packages/compaction/compaction-basic/src/config.ts:284-290)",
                "reduce retainTokens/retainRatio or raise thresholdTokens",
            ));
        }
        computed
    } else {
        0
    };

    let quote_tokens = resolve_quote_tokens(
        policy.retain_tail,
        policy.quote_ratio,
        policy.quote_tokens,
        Some(context_window),
    );

    Ok(ResolvedCompactSpec {
        context_window,
        threshold_ratio: policy.threshold_ratio,
        threshold_tokens,
        retain_tail: policy.retain_tail,
        retain_tokens,
        quote_tokens,
        quote_before_summary: policy.quote_before_summary,
        include_failed_tool_calls: policy.include_failed_tool_calls,
        max_tokens: policy.max_tokens,
        min_summary_tokens: policy.min_summary_tokens,
        summary_tool_result_limits: policy.summary_tool_result_limits,
    })
}

fn merge_tool_result_limits(
    base: ToolResultLimits,
    override_limits: Option<PartialToolResultLimits>,
) -> ToolResultLimits {
    match override_limits {
        None => base,
        Some(over) => ToolResultLimits {
            threshold_chars: over.threshold_chars.unwrap_or(base.threshold_chars),
            head_chars: over.head_chars.unwrap_or(base.head_chars),
            tail_chars: over.tail_chars.unwrap_or(base.tail_chars),
        },
    }
}

fn validate_ratio(field: &str, value: f64) -> Result<(), HarnessError> {
    if !value.is_finite() || value <= 0.0 || value > 1.0 {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("{field} to be a finite number in (0, 1]"),
            format!("{field}={value}"),
            "harness-context::config::validate_ratio (upstream: packages/compaction/compaction-basic/src/config.ts:535-539)",
            format!("set {field} to a finite number > 0.0 and <= 1.0"),
        ));
    }
    Ok(())
}

fn parse_ratio(field: &str, value: &SettingValue) -> Result<f64, HarnessError> {
    let Some(num) = value.as_f64() else {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("finite number in (0, 1] for {field}"),
            format!("{field} has kind {}", value.kind_name()),
            "harness-context::config::parse_ratio (upstream: packages/compaction/compaction-basic/src/config.ts:535-539)",
            format!("set {field} to a finite number in (0, 1]"),
        ));
    };
    validate_ratio(field, num)?;
    Ok(num)
}

fn parse_bool(field: &str, value: &SettingValue) -> Result<bool, HarnessError> {
    value.as_bool().ok_or_else(|| {
        HarnessError::new(
            ErrorCode::InvalidInput,
            format!("boolean for {field}"),
            format!("{field} has kind {}", value.kind_name()),
            "harness-context::config::parse_bool (upstream: packages/compaction/compaction-basic/src/config.ts:529-533)",
            format!("set {field} to true or false"),
        )
    })
}

fn parse_positive_u64(field: &str, value: &SettingValue) -> Result<u64, HarnessError> {
    match value {
        SettingValue::Int(n) if *n > 0 => Ok(*n as u64),
        SettingValue::Int(n) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("{field} to be a positive integer (>= 1)"),
            format!("{field}={n}"),
            "harness-context::config::parse_positive_u64 (upstream: packages/compaction/compaction-basic/src/config.ts:517-521)",
            format!("set {field} to an integer >= 1"),
        )),
        other => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("positive integer for {field}"),
            format!("{field} has kind {}", other.kind_name()),
            "harness-context::config::parse_positive_u64 (upstream: packages/compaction/compaction-basic/src/config.ts:517-521)",
            format!("set {field} to an integer >= 1"),
        )),
    }
}

fn parse_non_negative_u64(field: &str, value: &SettingValue) -> Result<u64, HarnessError> {
    match value {
        SettingValue::Int(n) if *n >= 0 => Ok(*n as u64),
        SettingValue::Int(n) => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("{field} to be a non-negative integer (>= 0)"),
            format!("{field}={n}"),
            "harness-context::config::parse_non_negative_u64 (upstream: packages/compaction/compaction-basic/src/config.ts:523-527)",
            format!("set {field} to an integer >= 0"),
        )),
        other => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("non-negative integer for {field}"),
            format!("{field} has kind {}", other.kind_name()),
            "harness-context::config::parse_non_negative_u64 (upstream: packages/compaction/compaction-basic/src/config.ts:523-527)",
            format!("set {field} to an integer >= 0"),
        )),
    }
}

fn parse_partial_tool_result_limits(
    value: &SettingValue,
) -> Result<PartialToolResultLimits, HarnessError> {
    let map = value.as_object().ok_or_else(|| {
        HarnessError::new(
            ErrorCode::InvalidInput,
            "JSON object for summaryToolResultLimits",
            format!("summaryToolResultLimits has kind {}", value.kind_name()),
            "harness-context::config::parse_partial_tool_result_limits (upstream: packages/compaction/compaction-basic/src/config.ts:448-458)",
            "pass an object with optional keys thresholdChars, headChars, tailChars",
        )
    })?;

    for key in map.keys() {
        if !TOOL_RESULT_LIMITS_KEYS.contains(&key.as_str()) {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "allowed summaryToolResultLimits key (thresholdChars, headChars, tailChars)",
                format!("unknown key `summaryToolResultLimits.{key}`"),
                "harness-context::config::parse_partial_tool_result_limits",
                "remove unknown keys from summaryToolResultLimits",
            ));
        }
    }

    let threshold_chars = map
        .get("thresholdChars")
        .map(|v| parse_positive_u64("summaryToolResultLimits.thresholdChars", v))
        .transpose()?
        .map(usize::try_from)
        .transpose()
        .map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "summaryToolResultLimits.thresholdChars within usize range",
                "integer out of usize bounds",
                "harness-context::config::parse_partial_tool_result_limits",
                "use a smaller positive integer for thresholdChars",
            )
        })?;
    let head_chars = map
        .get("headChars")
        .map(|v| parse_non_negative_u64("summaryToolResultLimits.headChars", v))
        .transpose()?
        .map(usize::try_from)
        .transpose()
        .map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "summaryToolResultLimits.headChars within usize range",
                "integer out of usize bounds",
                "harness-context::config::parse_partial_tool_result_limits",
                "use a smaller non-negative integer for headChars",
            )
        })?;
    let tail_chars = map
        .get("tailChars")
        .map(|v| parse_non_negative_u64("summaryToolResultLimits.tailChars", v))
        .transpose()?
        .map(usize::try_from)
        .transpose()
        .map_err(|_| {
            HarnessError::new(
                ErrorCode::InvalidInput,
                "summaryToolResultLimits.tailChars within usize range",
                "integer out of usize bounds",
                "harness-context::config::parse_partial_tool_result_limits",
                "use a smaller non-negative integer for tailChars",
            )
        })?;

    Ok(PartialToolResultLimits {
        threshold_chars,
        head_chars,
        tail_chars,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_headroom_inheritance_match_upstream() {
        let empty = SettingValue::empty_object();
        let cfg = resolve_basic_config_from_value(&empty).unwrap();
        assert_eq!(cfg.threshold_ratio, DEFAULT_THRESHOLD_RATIO);
        assert_eq!(cfg.headroom_tokens, DEFAULT_HEADROOM_TOKENS);
        assert!(!cfg.retain_tail);
        assert_eq!(cfg.retention, ResolvedRetention::Ratio(DEFAULT_RETAIN_RATIO));
        assert_eq!(cfg.quote_ratio, DEFAULT_QUOTE_RATIO);
        assert_eq!(cfg.quote_tokens, DEFAULT_QUOTE_TOKENS);
        assert!(!cfg.quote_before_summary);
        assert!(!cfg.include_failed_tool_calls);
        assert_eq!(cfg.max_tokens, DEFAULT_SUMMARY_TOKENS);
        assert_eq!(cfg.min_summary_tokens, DEFAULT_MIN_SUMMARY_TOKENS);
        assert_eq!(
            cfg.summary_tool_result_limits,
            DEFAULT_SUMMARY_TOOL_RESULT_LIMITS
        );

        // maxTokens inherits explicit headroomTokens when omitted; minSummaryTokens clamps to maxTokens.
        let small = SettingValue::from_json_str(r#"{"headroomTokens":8000}"#).unwrap();
        let small_cfg = resolve_basic_config_from_value(&small).unwrap();
        assert_eq!(small_cfg.max_tokens, 8000);
        assert_eq!(small_cfg.min_summary_tokens, 8000);

        // headroomTokens=0 without explicit maxTokens fails positive-integer check!
        let zero_hr = SettingValue::from_json_str(r#"{"headroomTokens":0}"#).unwrap();
        assert_eq!(
            resolve_basic_config_from_value(&zero_hr).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn malformed_unknown_deferred_and_cross_field_configs_fail_closed() {
        let bad_cases = [
            // Unknown key
            r#"{"bogusKey":1}"#,
            // Deferred key explicitly rejected fail-closed in this subset
            r#"{"summarizationProvider":"deepseek"}"#,
            r#"{"modelPolicies":[]}"#,
            r#"{"auto":true}"#,
            // Out-of-range ratios
            r#"{"thresholdRatio":0}"#,
            r#"{"thresholdRatio":1.01}"#,
            r#"{"quoteRatio":-0.1}"#,
            // Non-integer for integer fields
            r#"{"headroomTokens":32768.5}"#,
            r#"{"maxTokens":100.25}"#,
            r#"{"quoteTokens":-1}"#,
            // Wrong types (also verify secret string not echoed)
            r#"{"retainTail":"sk-secret-do-not-echo"}"#,
            // Mutual exclusion
            r#"{"retainRatio":0.1,"retainTokens":4096}"#,
            // retainTail with retainRatio >= thresholdRatio
            r#"{"retainTail":true,"thresholdRatio":0.5,"retainRatio":0.5}"#,
            // minSummaryTokens > maxTokens
            r#"{"maxTokens":4096,"minSummaryTokens":8192}"#,
            // summaryToolResultLimits overflow & unknown nested key
            r#"{"summaryToolResultLimits":{"thresholdChars":100,"headChars":60,"tailChars":20}}"#,
            r#"{"summaryToolResultLimits":{"extra":1}}"#,
        ];

        for raw in bad_cases {
            let val = SettingValue::from_json_str(raw).unwrap();
            let err = resolve_basic_config_from_value(&val).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "case should fail: {raw}");
            assert!(
                !err.to_string().contains("sk-secret-do-not-echo"),
                "error must never echo raw string payload"
            );
        }

        // Non-finite float ratio rejected.
        let nan_cfg = BasicCompactionConfigSubset {
            threshold_ratio: Some(f64::NAN),
            ..BasicCompactionConfigSubset::default()
        };
        assert_eq!(
            resolve_basic_config(&nan_cfg).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn resolve_compact_spec_and_quote_tokens_match_upstream_scaling() {
        let policy = resolve_basic_config(&BasicCompactionConfigSubset::default()).unwrap();

        // 128k window: threshold = min(floor(128_000 * 0.9) = 115_200, 128_000 - 32_768 = 95_232) = 95_232.
        // room = 32_768 -> fitted_output_cap(65536, 128000, 95232) = 24_576 >= 16_384 (ok!).
        // quote_tokens = min(32_768, floor(128_000 * 0.16) = 20_480) = 20_480.
        let spec = resolve_compact_spec(&policy, 128_000, 8_192).unwrap();
        assert_eq!(spec.threshold_tokens, 95_232);
        assert_eq!(spec.retain_tokens, 0);
        assert_eq!(spec.quote_tokens, 20_480);

        // With retainTail=true & retainRatio=0.16: message_budget = 128_000 - 8_000 = 120_000 -> retain = 19_200, quote = 0.
        let tail_policy = resolve_basic_config(&BasicCompactionConfigSubset {
            retain_tail: Some(true),
            ..BasicCompactionConfigSubset::default()
        })
        .unwrap();
        let tail_spec = resolve_compact_spec(&tail_policy, 128_000, 8_000).unwrap();
        assert_eq!(tail_spec.retain_tokens, 19_200);
        assert_eq!(tail_spec.quote_tokens, 0);

        // Window too small for headroom -> error.
        assert_eq!(
            resolve_compact_spec(&policy, 32_768, 0).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Window where pressure threshold leaves < minSummaryTokens -> error.
        let tight = resolve_basic_config(&BasicCompactionConfigSubset {
            headroom_tokens: Some(1_000),
            max_tokens: Some(16_384),
            min_summary_tokens: Some(16_384),
            ..BasicCompactionConfigSubset::default()
        })
        .unwrap();
        assert_eq!(
            resolve_compact_spec(&tight, 100_000, 0).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // retainTail with explicit retainTokens >= thresholdTokens fails closed.
        let high_retain = resolve_basic_config(&BasicCompactionConfigSubset {
            retain_tail: Some(true),
            retain_tokens: Some(95_232),
            ..BasicCompactionConfigSubset::default()
        })
        .unwrap();
        assert_eq!(
            resolve_compact_spec(&high_retain, 128_000, 0)
                .unwrap_err()
                .code,
            ErrorCode::InvalidInput
        );

        // Unknown context window returns absolute quote_tokens (or 0 with retain_tail).
        assert_eq!(resolve_quote_tokens(false, 0.16, 32_768, None), 32_768);
        assert_eq!(resolve_quote_tokens(true, 0.16, 32_768, None), 0);
    }
}
