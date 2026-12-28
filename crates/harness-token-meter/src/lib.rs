//! `harness-token-meter` — Pure-`std` DeepSeek token-meter pure logic:
//! fixed-density heuristic estimation, route-priced surface totals, exact
//! per-turn usage aggregation, and the surface/usage/pressure/breakdown/
//! measurement projection folds.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/token-meter/src/types.ts:12-54`
//!     (`TokenMeterConfig`, `TokenMeasurementBaseline`, `TokenMeasurement`,
//!     `TokenSurfaceNode`)
//!   - `upstream/dsh/packages/llm/token-meter/src/estimate.ts:12-104`
//!     (`CHARS_PER_TOKEN = 4`, `BLOCK_OVERHEAD`, `ROLE_OVERHEAD`,
//!     `estimateStructuralBlock`, `estimateContent`, `estimateSystemMessage`,
//!     `estimateMessage`, `estimateToolsTokens`)
//!   - `upstream/dsh/packages/llm/token-meter/src/route-pricing.ts:15-76`
//!     (`PricedSurface`, `priceSurface`, occurrence-count fail-loud)
//!   - `upstream/dsh/packages/llm/token-meter/src/turn-usage.ts:6-278`
//!     (`TurnTokenUsage`, `isCount`, `safeSum`, `normalizeUsage`,
//!     `aggregateAttempts`, `deriveTurnTokenUsage` lifecycle state machine)
//!   - `upstream/dsh/packages/llm/token-meter/src/surface-fold.ts:15-133`
//!     (`MeterSurfaceNode`, `SurfaceTokenPlan`, `planSurfaceTokens`,
//!     `commitSurfaceTokens`)
//!   - `upstream/dsh/packages/llm/token-meter/src/surface-projection.ts:19-86`
//!     (`ShadowPriceClaim`, `foldSurfaceProjection` shadow-price protocol)
//!   - `upstream/dsh/packages/llm/token-meter/src/projection.ts:15-79`
//!     (`TokenUsageProjection`, `ContextPressureProjection`,
//!     `ContextBreakdownProjection` vocabulary)
//!   - `upstream/dsh/packages/llm/token-meter/src/usage-projection.ts:14-217`
//!     (`tokenUsage` v3 fold, `contextPressure` v6 fold and wire view)
//!   - `upstream/dsh/packages/llm/token-meter/src/breakdown-projection.ts:20-185`
//!     (`contextBreakdown` v7 fold, `placeSurfaceEvent`, `withTotals`)
//!   - `upstream/dsh/packages/llm/token-meter/src/measurement-projection.ts:87-187`
//!     (`tokenMeasurement` v2 state, `advanceMeasurement`, invalid-seq latch)
//!   - `upstream/dsh/packages/llm/token-meter/src/index.ts:55-77,150-195`
//!     (`usageTokens`, `validateConfigKeys`, `measure` baseline selection;
//!     Cordis service/registration/replay wiring is host work, deferred)
//!   - `upstream/dsh/packages/llm/llm/src/types.ts:75-163,192-237`
//!     (content-block shapes, `TokenUsage`, `LlmImageRequestPrice`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero IO; events, derived messages, stream samples, route pricing and
//!     file-handle text are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, byte/count
//!     caps before scanning, zero panics on public APIs)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums make
//!     baseline/attempt/claim states unrepresentable-when-invalid)
//!   - Message/prompt/file/route text never enters `Debug` (lengths only).
//! - **Known differences** (`docs/tasks/M2-batch26.yaml`): Cordis service,
//!   event subscription, session-log replay, provider/route resolution and
//!   projection registration are deferred to the host batch; callers distill
//!   log events into the input enums here (derived message, last stream usage
//!   sample, attempt-finish flag, canonical-header tools, header equality).
//!   Provider counts arrive as raw `f64` ([`RawTokenUsage`]) so fractional,
//!   negative, non-finite and unsafe-integer values fail closed exactly like
//!   upstream `isCount` (`turn-usage.ts:59-61`); validated totals are `u64`
//!   capped at `Number.MAX_SAFE_INTEGER` where upstream arithmetic is
//!   JS-`number` based (cumulative usage-projection buckets are checked `u64`
//!   only). JS string `.length` is UTF-16 code units, so estimation counts
//!   UTF-16 units, not UTF-8 bytes. Structural JSON length is computed over
//!   `harness_types::JsonValue` without materializing the string; float
//!   formatting follows Rust `Display` (differs from JS for extreme
//!   exponents) and non-finite floats are rejected instead of stringifying
//!   to `null`. JS `trim` and Rust `char::is_whitespace` differ on a few code
//!   points. Upstream infallible estimators return a structured five-field
//!   error here when Bar v2 caps ([`MAX_TEXT_BYTES`] etc.) or checked
//!   arithmetic trip; upstream throws become the same error type. Nested
//!   attachments (e.g. inside tool results) must be flattened by the caller:
//!   attachment collection is top-level only, as upstream
//!   (`surface-fold.ts:44-61`). Fractional `visualTokens` are rejected.
//! - Authored by Muse under the batch26 quota-degradation rule (agy 429;
//!   see `docs/tasks/M2-batch26.yaml` review_record).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError, JsonValue};

/// Cordis service name (`index.ts:98`); registration is host wiring.
pub const PLUGIN_NAME: &str = "tokenMeter";
/// Services used by the plugin (`index.ts:91`).
pub const INJECT_SERVICES: &[&str] = &["sessionProjections"];
/// `tokenUsage` projection key (`usage-projection.ts:113`).
pub const TOKEN_USAGE_PROJECTION_KEY: &str = "tokenUsage";
/// `tokenUsage` projection state version (`usage-projection.ts:114`).
pub const TOKEN_USAGE_STATE_VERSION: u32 = 3;
/// `contextPressure` projection key (`usage-projection.ts:172`).
pub const CONTEXT_PRESSURE_PROJECTION_KEY: &str = "contextPressure";
/// `contextPressure` projection state version (`usage-projection.ts:173`).
pub const CONTEXT_PRESSURE_STATE_VERSION: u32 = 6;
/// `contextBreakdown` projection key (`breakdown-projection.ts:146`).
pub const CONTEXT_BREAKDOWN_PROJECTION_KEY: &str = "contextBreakdown";
/// `contextBreakdown` projection state version (`breakdown-projection.ts:147`).
pub const CONTEXT_BREAKDOWN_STATE_VERSION: u32 = 7;
/// `tokenMeasurement` projection key (`measurement-projection.ts:173`).
pub const TOKEN_MEASUREMENT_PROJECTION_KEY: &str = "tokenMeasurement";
/// `tokenMeasurement` projection state version (`measurement-projection.ts:174`).
pub const TOKEN_MEASUREMENT_STATE_VERSION: u32 = 2;

/// Fixed text-density estimate (`estimate.ts:13`).
pub const CHARS_PER_TOKEN: u64 = 4;
/// Per-block structural overhead (`estimate.ts:16`).
const BLOCK_OVERHEAD: u64 = 4;
/// Role-field framing overhead (`estimate.ts:19`).
pub const ROLE_OVERHEAD: u64 = 4;
/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`); upstream `isSafeInteger` bound.
pub const MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;

/// Bar v2 cap on bytes scanned from one text/name/arguments field.
pub const MAX_TEXT_BYTES: usize = 4_194_304;
/// Bar v2 cap on content blocks in one message.
pub const MAX_BLOCKS_PER_MESSAGE: usize = 8192;
/// Bar v2 cap on tool schemas in one request envelope.
pub const MAX_TOOLS: usize = 4096;
/// Bar v2 cap on priced surface nodes retained at once.
pub const MAX_SURFACE_NODES: usize = 100_000;
/// Bar v2 cap on image/file occurrences collected from one node.
pub const MAX_ATTACHMENTS_PER_NODE: usize = 4096;
/// Bar v2 cap on image/file occurrences across one priced surface.
pub const MAX_TOTAL_ATTACHMENTS: usize = 100_000;
/// Bar v2 cap on events folded in one turn derivation.
pub const MAX_TURN_EVENTS: usize = 100_000;
/// Bar v2 cap on surviving system nodes in the breakdown fold.
pub const MAX_SYSTEM_NODES: usize = 8192;
/// Bar v2 cap on shadowed seqs named by one compaction event.
pub const MAX_SHADOWED_SEQS: usize = 100_000;
/// Bar v2 cap on provider/model route string bytes (longer routes are unattributed).
pub const MAX_ROUTE_BYTES: usize = 1024;
/// Bar v2 cap on structural JSON nesting depth (matches `harness-types` default).
pub const MAX_JSON_DEPTH: usize = 32;
/// Bar v2 cap on structural JSON nodes priced in one call.
pub const MAX_JSON_NODES: usize = 16_384;
/// Bar v2 cap on config keys inspected by [`validate_config_keys`].
pub const MAX_CONFIG_KEYS: usize = 64;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenMeterErrorCode {
    /// A provider count was fractional, negative, non-finite or unsafe.
    InvalidCount,
    /// A byte/count cap tripped before scanning (Bar v2).
    InputTooLarge,
    /// Checked arithmetic exceeded `u64`/`i64`/`MAX_SAFE_INTEGER`.
    Overflow,
    /// A surface replacement named a range absent from the surface.
    InvalidRange,
    /// A replacement contradicted the armed shadow-price claim.
    ClaimMismatch,
    /// Route image pricing answered a different occurrence count.
    RoutePricingMismatch,
    /// A config key was supplied; the fixed estimator has no settings.
    UnknownConfigKey,
    /// A lifecycle boundary was missing, duplicated or mismatched.
    InvalidState,
    /// Caller-supplied surface figures contradict each other.
    InconsistentSurface,
}

impl TokenMeterErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidCount => "INVALID_COUNT",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::Overflow => "OVERFLOW",
            Self::InvalidRange => "INVALID_RANGE",
            Self::ClaimMismatch => "CLAIM_MISMATCH",
            Self::RoutePricingMismatch => "ROUTE_PRICING_MISMATCH",
            Self::UnknownConfigKey => "UNKNOWN_CONFIG_KEY",
            Self::InvalidState => "INVALID_STATE",
            Self::InconsistentSurface => "INCONSISTENT_SURFACE",
        }
    }
    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_COUNT" => Some(Self::InvalidCount),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "OVERFLOW" => Some(Self::Overflow),
            "INVALID_RANGE" => Some(Self::InvalidRange),
            "CLAIM_MISMATCH" => Some(Self::ClaimMismatch),
            "ROUTE_PRICING_MISMATCH" => Some(Self::RoutePricingMismatch),
            "UNKNOWN_CONFIG_KEY" => Some(Self::UnknownConfigKey),
            "INVALID_STATE" => Some(Self::InvalidState),
            "INCONSISTENT_SURFACE" => Some(Self::InconsistentSurface),
            _ => None,
        }
    }
    fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidCount => "supply finite non-negative safe-integer token counts",
            Self::InputTooLarge => "split the input or raise the documented Bar v2 cap deliberately",
            Self::Overflow => "reduce token counts below Number.MAX_SAFE_INTEGER",
            Self::InvalidRange => "replay the surface from the durable log before replacing",
            Self::ClaimMismatch => "append the metering event immediately before its replacement",
            Self::RoutePricingMismatch => "return exactly one price per image occurrence, in order",
            Self::UnknownConfigKey => "remove the key; the fixed estimator has no settings",
            Self::InvalidState => "fold events in durable log order with matched step boundaries",
            Self::InconsistentSurface => "reprice the surface so node prices sum to the surface total",
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries message text.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenMeterError {
    /// Machine-routable failure class.
    pub code: TokenMeterErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (counts/lengths only).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl TokenMeterError {
    fn new(
        code: TokenMeterErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            message: code.as_str().to_string(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
        }
    }
    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            ErrorCode::InvalidInput,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for TokenMeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenMeterError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for TokenMeterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected {}, found {}",
            self.code.as_str(),
            self.expected,
            self.found
        )
    }
}

impl std::error::Error for TokenMeterError {}

type MeterResult<T> = Result<T, TokenMeterError>;

fn overflow(location: &'static str, found: impl Into<String>) -> TokenMeterError {
    TokenMeterError::new(
        TokenMeterErrorCode::Overflow,
        format!("token total <= {MAX_SAFE_INTEGER}"),
        found,
        location,
    )
}

fn too_large(
    location: &'static str,
    what: &'static str,
    limit: usize,
    found: usize,
) -> TokenMeterError {
    TokenMeterError::new(
        TokenMeterErrorCode::InputTooLarge,
        format!("{what} <= {limit}"),
        format!("{what}={found}"),
        location,
    )
}

/// Checked token addition capped at `MAX_SAFE_INTEGER` (JS-number arithmetic).
fn add_tokens(a: u64, b: u64, location: &'static str) -> MeterResult<u64> {
    let total = a
        .checked_add(b)
        .ok_or_else(|| overflow(location, format!("{a}+{b}")))?;
    if total > MAX_SAFE_INTEGER {
        return Err(overflow(location, format!("{a}+{b}")));
    }
    Ok(total)
}

/// Validate one already-typed count against the safe-integer bound.
fn check_count(value: u64, location: &'static str) -> MeterResult<u64> {
    if value > MAX_SAFE_INTEGER {
        return Err(overflow(location, format!("count={value}")));
    }
    Ok(value)
}

/// Parse one raw provider count exactly like upstream `isCount`
/// (`turn-usage.ts:59-61`): finite, non-negative, integral, safe.
pub fn parse_safe_count(value: f64) -> Option<u64> {
    if !value.is_finite() || value < 0.0 || value.fract() != 0.0 {
        return None;
    }
    if value > MAX_SAFE_INTEGER as f64 {
        return None;
    }
    // `-0.0` passes upstream (`-0 >= 0`) and lands here as 0.
    Some(value as u64)
}

/// Provider-reported usage as raw JS numbers (`llm/types.ts:192-207`).
/// Counts stay `f64` until validated so malformed samples fail closed.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RawTokenUsage {
    /// Uncached prompt input tokens.
    pub input_tokens: f64,
    /// Output tokens (reasoning included).
    pub output_tokens: f64,
    /// Exact full-call total, when the adapter preserves one.
    pub total_tokens: Option<f64>,
    /// Cache-read prompt tokens, when reported.
    pub cache_read_tokens: Option<f64>,
    /// Cache-write prompt tokens, when reported.
    pub cache_write_tokens: Option<f64>,
    /// Reasoning subset of output, when reported.
    pub reasoning_tokens: Option<f64>,
}

impl RawTokenUsage {
    /// Usage with only the two required buckets.
    pub const fn new(input_tokens: f64, output_tokens: f64) -> Self {
        Self {
            input_tokens,
            output_tokens,
            total_tokens: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
        }
    }
}

/// Sum disjoint provider buckets without double-counting reasoning
/// (`index.ts:56-61`); `None` when any present bucket is not a safe count
/// or the sum leaves the safe range.
pub fn usage_tokens(usage: &RawTokenUsage) -> Option<u64> {
    let mut total = parse_safe_count(usage.input_tokens)?;
    for bucket in [
        usage.cache_read_tokens,
        usage.cache_write_tokens,
        Some(usage.output_tokens),
    ] {
        if let Some(raw) = bucket {
            total = total.checked_add(parse_safe_count(raw)?)?;
            if total > MAX_SAFE_INTEGER {
                return None;
            }
        }
    }
    Some(total)
}

/// Prompt-side pressure of one request: input plus cache traffic, no output
/// (`usage-projection.ts:77-79`); `None` on any unsafe bucket.
pub fn pressure_tokens_from_usage(usage: &RawTokenUsage) -> Option<u64> {
    let mut total = parse_safe_count(usage.input_tokens)?;
    for bucket in [usage.cache_read_tokens, usage.cache_write_tokens] {
        if let Some(raw) = bucket {
            total = total.checked_add(parse_safe_count(raw)?)?;
            if total > MAX_SAFE_INTEGER {
                return None;
            }
        }
    }
    Some(total)
}

/// Conversation role vocabulary; only `system` prices specially
/// (`estimate.ts:90-93`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MeterRole {
    /// System-prompt node (`estimateSystemMessage` pricing).
    System,
    /// Developer message.
    Developer,
    /// User message.
    User,
    /// Assistant message.
    Assistant,
    /// Tool-result message.
    Tool,
}

impl MeterRole {
    /// Lowercase canonical wire role label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Developer => "developer",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

/// One content block distilled for pricing (`llm/types.ts:75-163`).
/// `Structural` carries merge-extended / tool-addition / tool-removal blocks
/// as their whole JSON value, priced by structural length upstream.
#[derive(Clone, PartialEq)]
pub enum MeterBlock {
    /// Plain text (`types.ts:75-78`).
    Text {
        /// Visible text.
        text: String,
    },
    /// Reasoning text (`types.ts:81-84`).
    Reasoning {
        /// Reasoning content.
        text: String,
    },
    /// Tool invocation (`types.ts:118-125`); `id` is unpriced by
    /// `estimateContent` but part of the structural JSON price.
    ToolCall {
        /// Provider-issued call id.
        id: String,
        /// Registered tool name.
        name: String,
        /// Raw JSON argument string.
        arguments: String,
    },
    /// Durable image reference (`types.ts:92-103`); `attachment` is the
    /// attachment reference JSON, `offloaded` the offload mark.
    Image {
        /// Attachment reference JSON value.
        attachment: JsonValue,
        /// Whether a durable offload decision replaced the bytes.
        offloaded: bool,
    },
    /// Durable file reference (`types.ts:111-115`).
    File {
        /// Attachment reference JSON value.
        attachment: JsonValue,
    },
    /// Any other block, as its whole JSON value (merge-extensible default).
    Structural {
        /// Whole block JSON value.
        value: JsonValue,
    },
}

impl fmt::Debug for MeterBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text { text } => f
                .debug_struct("Text")
                .field("text_len", &text.len())
                .finish(),
            Self::Reasoning { text } => f
                .debug_struct("Reasoning")
                .field("text_len", &text.len())
                .finish(),
            Self::ToolCall {
                id,
                name,
                arguments,
            } => f
                .debug_struct("ToolCall")
                .field("id_len", &id.len())
                .field("name_len", &name.len())
                .field("arguments_len", &arguments.len())
                .finish(),
            Self::Image {
                attachment,
                offloaded,
            } => f
                .debug_struct("Image")
                .field("attachment", attachment)
                .field("offloaded", offloaded)
                .finish(),
            Self::File { attachment } => f
                .debug_struct("File")
                .field("attachment", attachment)
                .finish(),
            Self::Structural { value } => f
                .debug_struct("Structural")
                .field("value", value)
                .finish(),
        }
    }
}

/// One model-visible message distilled for pricing.
#[derive(Clone, PartialEq)]
pub struct MeterMessage {
    /// Message role.
    pub role: MeterRole,
    /// Ordered content blocks.
    pub content: Vec<MeterBlock>,
}

impl MeterMessage {
    /// Construct a message from role and blocks.
    pub fn new(role: MeterRole, content: Vec<MeterBlock>) -> Self {
        Self { role, content }
    }
    /// Construct a single-text-block message.
    pub fn text(role: MeterRole, text: impl Into<String>) -> Self {
        Self::new(
            role,
            vec![MeterBlock::Text {
                text: text.into(),
            }],
        )
    }
}

impl fmt::Debug for MeterMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeterMessage")
            .field("role", &self.role)
            .field("blocks", &self.content.len())
            .finish()
    }
}

/// UTF-16 code-unit length of one field, byte-capped before scanning.
/// JS `.length` counts UTF-16 units (`estimate.ts` throughout).
fn utf16_len(text: &str, location: &'static str) -> MeterResult<u64> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(too_large(
            location,
            "text_bytes",
            MAX_TEXT_BYTES,
            text.len(),
        ));
    }
    let mut units: u64 = 0;
    for ch in text.chars() {
        units = add_tokens(units, ch.len_utf16() as u64, location)?;
    }
    Ok(units)
}

/// `Math.ceil(units / CHARS_PER_TOKEN)` with checked arithmetic.
fn ceil_tokens(units: u64, location: &'static str) -> MeterResult<u64> {
    let bumped = units
        .checked_add(CHARS_PER_TOKEN - 1)
        .ok_or_else(|| overflow(location, format!("units={units}")))?;
    Ok(bumped / CHARS_PER_TOKEN)
}

/// UTF-16 length of `JSON.stringify(text)` (quoted, escaped).
fn json_string_utf16_len(text: &str, location: &'static str) -> MeterResult<u64> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(too_large(
            location,
            "text_bytes",
            MAX_TEXT_BYTES,
            text.len(),
        ));
    }
    let mut units: u64 = 2;
    for ch in text.chars() {
        let escaped = match ch {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            c if (c as u32) < 0x20 => 6,
            c => c.len_utf16() as u64,
        };
        units = add_tokens(units, escaped, location)?;
    }
    Ok(units)
}

/// Bounded structural-JSON length walker (depth/node caps, Bar v2).
struct JsonLenWalker {
    nodes: usize,
    location: &'static str,
}

impl JsonLenWalker {
    fn value_len(&mut self, value: &JsonValue, depth: usize) -> MeterResult<u64> {
        self.nodes = self.nodes.checked_add(1).ok_or_else(|| {
            too_large(self.location, "json_nodes", MAX_JSON_NODES, usize::MAX)
        })?;
        if self.nodes > MAX_JSON_NODES {
            return Err(too_large(
                self.location,
                "json_nodes",
                MAX_JSON_NODES,
                self.nodes,
            ));
        }
        if depth > MAX_JSON_DEPTH {
            return Err(too_large(
                self.location,
                "json_depth",
                MAX_JSON_DEPTH,
                depth,
            ));
        }
        match value {
            JsonValue::Null => Ok(4),
            JsonValue::Bool(true) => Ok(4),
            JsonValue::Bool(false) => Ok(5),
            JsonValue::Int(n) => Ok(n.to_string().len() as u64),
            JsonValue::Float(v) => {
                if !v.is_finite() {
                    return Err(TokenMeterError::new(
                        TokenMeterErrorCode::InvalidCount,
                        "finite JSON number",
                        "non-finite float",
                        self.location,
                    ));
                }
                Ok(v.to_string().len() as u64)
            }
            JsonValue::String(s) => json_string_utf16_len(s, self.location),
            JsonValue::Array(items) => {
                let mut total: u64 = 2;
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        total = add_tokens(total, 1, self.location)?;
                    }
                    total = add_tokens(
                        total,
                        self.value_len(item, depth + 1)?,
                        self.location,
                    )?;
                }
                Ok(total)
            }
            JsonValue::Object(map) => {
                let mut total: u64 = 2;
                for (index, (key, item)) in map.iter().enumerate() {
                    if index > 0 {
                        total = add_tokens(total, 1, self.location)?;
                    }
                    total = add_tokens(
                        total,
                        json_string_utf16_len(key, self.location)?,
                        self.location,
                    )?;
                    total = add_tokens(total, 1, self.location)?;
                    total = add_tokens(
                        total,
                        self.value_len(item, depth + 1)?,
                        self.location,
                    )?;
                }
                Ok(total)
            }
        }
    }
}

/// UTF-16 length of `JSON.stringify(value)` under Bar v2 caps.
fn json_utf16_len(value: &JsonValue, location: &'static str) -> MeterResult<u64> {
    JsonLenWalker { nodes: 0, location }.value_len(value, 0)
}

/// UTF-16 length of a block's whole JSON form, as `JSON.stringify(block)`.
fn block_json_len(block: &MeterBlock, location: &'static str) -> MeterResult<u64> {
    match block {
        MeterBlock::Text { text } => {
            let prefix = "{\"type\":\"text\",\"text\":".len() as u64;
            add_tokens(
                add_tokens(prefix, json_string_utf16_len(text, location)?, location)?,
                1,
                location,
            )
        }
        MeterBlock::Reasoning { text } => {
            let prefix = "{\"type\":\"reasoning\",\"text\":".len() as u64;
            add_tokens(
                add_tokens(prefix, json_string_utf16_len(text, location)?, location)?,
                1,
                location,
            )
        }
        MeterBlock::ToolCall {
            id,
            name,
            arguments,
        } => {
            let mut total = "{\"type\":\"tool-call\",\"id\":".len() as u64;
            total = add_tokens(total, json_string_utf16_len(id, location)?, location)?;
            total = add_tokens(total, ",\"name\":".len() as u64, location)?;
            total = add_tokens(total, json_string_utf16_len(name, location)?, location)?;
            total = add_tokens(total, ",\"arguments\":".len() as u64, location)?;
            total = add_tokens(
                total,
                json_string_utf16_len(arguments, location)?,
                location,
            )?;
            add_tokens(total, 1, location)
        }
        MeterBlock::Image {
            attachment,
            offloaded,
        } => {
            let mut total = "{\"type\":\"image\",\"attachment\":".len() as u64;
            total = add_tokens(total, json_utf16_len(attachment, location)?, location)?;
            if *offloaded {
                total = add_tokens(total, ",\"offloaded\":true".len() as u64, location)?;
            }
            add_tokens(total, 1, location)
        }
        MeterBlock::File { attachment } => {
            let prefix = "{\"type\":\"file\",\"attachment\":".len() as u64;
            add_tokens(
                add_tokens(prefix, json_utf16_len(attachment, location)?, location)?,
                1,
                location,
            )
        }
        MeterBlock::Structural { value } => json_utf16_len(value, location),
    }
}

/// Structural JSON price of one block (`estimate.ts:29-35`). Image offload
/// marks do not change this reference-only heuristic.
pub fn estimate_structural_block(block: &MeterBlock) -> MeterResult<u64> {
    let location = "harness-token-meter::estimate_structural_block (estimate.ts:29)";
    let json_len = match block {
        MeterBlock::Image { attachment, .. } => {
            // Reference form: the block without its `offloaded` mark.
            let prefix = "{\"type\":\"image\",\"attachment\":".len() as u64;
            add_tokens(
                add_tokens(prefix, json_utf16_len(attachment, location)?, location)?,
                1,
                location,
            )?
        }
        other => block_json_len(other, location)?,
    };
    add_tokens(BLOCK_OVERHEAD, ceil_tokens(json_len, location)?, location)
}

/// Price content blocks under the fixed density heuristic
/// (`estimate.ts:42-63`).
pub fn estimate_content(blocks: &[MeterBlock]) -> MeterResult<u64> {
    let location = "harness-token-meter::estimate_content (estimate.ts:42)";
    if blocks.len() > MAX_BLOCKS_PER_MESSAGE {
        return Err(too_large(
            location,
            "blocks",
            MAX_BLOCKS_PER_MESSAGE,
            blocks.len(),
        ));
    }
    let mut tokens: u64 = 0;
    for block in blocks {
        let priced = match block {
            MeterBlock::Text { text } | MeterBlock::Reasoning { text } => add_tokens(
                ceil_tokens(utf16_len(text, location)?, location)?,
                BLOCK_OVERHEAD,
                location,
            )?,
            MeterBlock::ToolCall {
                name, arguments, ..
            } => {
                let mut sum = ceil_tokens(utf16_len(name, location)?, location)?;
                sum = add_tokens(
                    sum,
                    ceil_tokens(utf16_len(arguments, location)?, location)?,
                    location,
                )?;
                add_tokens(sum, BLOCK_OVERHEAD, location)?
            }
            other => estimate_structural_block(other)?,
        };
        tokens = add_tokens(tokens, priced, location)?;
    }
    Ok(tokens)
}

/// Price one synthetic text block, as route pricing does per occurrence
/// (`route-pricing.ts:60,69`).
fn estimate_text_block(text: &str, location: &'static str) -> MeterResult<u64> {
    add_tokens(
        ceil_tokens(utf16_len(text, location)?, location)?,
        BLOCK_OVERHEAD,
        location,
    )
}

/// Price the rendered system prompt (`estimate.ts:73-82`): trimmed text
/// blocks joined by blank lines, non-text blocks at structural JSON length,
/// no per-block overhead; 0 for empty content.
pub fn estimate_system_message(message: &MeterMessage) -> MeterResult<u64> {
    let location = "harness-token-meter::estimate_system_message (estimate.ts:73)";
    if message.content.len() > MAX_BLOCKS_PER_MESSAGE {
        return Err(too_large(
            location,
            "blocks",
            MAX_BLOCKS_PER_MESSAGE,
            message.content.len(),
        ));
    }
    let mut characters: u64 = 0;
    for block in &message.content {
        let part = match block {
            MeterBlock::Text { text } => {
                if text.len() > MAX_TEXT_BYTES {
                    return Err(too_large(
                        location,
                        "text_bytes",
                        MAX_TEXT_BYTES,
                        text.len(),
                    ));
                }
                utf16_len(text.trim(), location)?
            }
            other => block_json_len(other, location)?,
        };
        if part == 0 {
            continue;
        }
        if characters > 0 {
            characters = add_tokens(characters, 2, location)?;
        }
        characters = add_tokens(characters, part, location)?;
    }
    if characters == 0 {
        return Ok(0);
    }
    add_tokens(ceil_tokens(characters, location)?, ROLE_OVERHEAD, location)
}

/// Heuristically price one model-visible message (`estimate.ts:90-93`);
/// a system-role message prices as [`estimate_system_message`].
pub fn estimate_message(message: &MeterMessage) -> MeterResult<u64> {
    if message.role == MeterRole::System {
        return estimate_system_message(message);
    }
    let location = "harness-token-meter::estimate_message (estimate.ts:90)";
    add_tokens(estimate_content(&message.content)?, ROLE_OVERHEAD, location)
}

/// Price the tool-schema part of a request envelope (`estimate.ts:101-104`);
/// `None` (no envelope / no tools field) or empty prices 0.
pub fn estimate_tools_tokens(tools: Option<&[JsonValue]>) -> MeterResult<u64> {
    let location = "harness-token-meter::estimate_tools_tokens (estimate.ts:101)";
    let Some(tools) = tools else {
        return Ok(0);
    };
    if tools.is_empty() {
        return Ok(0);
    }
    if tools.len() > MAX_TOOLS {
        return Err(too_large(location, "tools", MAX_TOOLS, tools.len()));
    }
    let mut walker = JsonLenWalker { nodes: 0, location };
    let mut json_len: u64 = 2;
    for (index, tool) in tools.iter().enumerate() {
        if index > 0 {
            json_len = add_tokens(json_len, 1, location)?;
        }
        json_len = add_tokens(json_len, walker.value_len(tool, 1)?, location)?;
    }
    add_tokens(ceil_tokens(json_len, location)?, BLOCK_OVERHEAD, location)
}

/// Token-meter plugin configuration; the fixed estimator has no settings
/// (`types.ts:13`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenMeterConfig;

/// Reject stale or misspelled config keys (`index.ts:73-77`). Key text is
/// never echoed into the error (length only).
pub fn validate_config_keys(keys: &[&str]) -> MeterResult<TokenMeterConfig> {
    let location = "harness-token-meter::validate_config_keys (index.ts:73)";
    if keys.len() > MAX_CONFIG_KEYS {
        return Err(too_large(
            location,
            "config_keys",
            MAX_CONFIG_KEYS,
            keys.len(),
        ));
    }
    if let Some(first) = keys.first() {
        return Err(TokenMeterError::new(
            TokenMeterErrorCode::UnknownConfigKey,
            "no config keys (no settings are supported)",
            format!("key_len={}", first.len()),
            location,
        ));
    }
    Ok(TokenMeterConfig)
}

/// The baseline from which a signed surface delta produces current pressure
/// (`types.ts:16-19`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TokenMeasurementBaseline {
    /// No envelope and an empty surface.
    None,
    /// Heuristic anchor price.
    Estimated {
        /// Anchor tokens.
        tokens: u64,
    },
    /// Provider-usage anchor at least as large as the heuristic anchor.
    Usage {
        /// Anchor tokens (`usageTokens(usage)`).
        tokens: u64,
        /// The provider usage the anchor came from.
        usage: RawTokenUsage,
    },
}

impl TokenMeasurementBaseline {
    /// Anchor tokens; 0 for [`TokenMeasurementBaseline::None`].
    pub const fn tokens(&self) -> u64 {
        match self {
            Self::None => 0,
            Self::Estimated { tokens } | Self::Usage { tokens, .. } => *tokens,
        }
    }
    /// Wire kind label (`types.ts:17-19`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Estimated { .. } => "estimated",
            Self::Usage { .. } => "usage",
        }
    }
}

/// One token-priced node in the current ordered session surface
/// (`types.ts:38-54`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenSurfaceNode {
    /// Durable sequence number of the surface event.
    pub seq: u64,
    /// Request-pressure tokens under the measured route.
    pub tokens: u64,
    /// Fixed-heuristic tokens for the same message, route-independent.
    pub heuristic_tokens: u64,
}

/// Detached request-pressure and surface snapshot at one consumed log
/// revision (`types.ts:22-35`).
#[derive(Debug, Clone, PartialEq)]
pub struct TokenMeasurement {
    /// Number of durable events consumed; the next unread event seq.
    pub log_revision: u64,
    /// Provider or heuristic anchor used for this measurement.
    pub baseline: TokenMeasurementBaseline,
    /// Signed repricing of current surface content relative to the anchor.
    pub surface_delta_tokens: i64,
    /// Non-negative current request-and-response pressure.
    pub total_tokens: u64,
    /// Total route-priced request tokens across the current surface.
    pub surface_tokens: u64,
    /// Current surface nodes in positional head-to-tail order.
    pub nodes: Vec<TokenSurfaceNode>,
}

/// Durable cumulative provider usage for a complete session log; the four
/// buckets are disjoint and reasoning is not accumulated again
/// (`projection.ts:15-20`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsageProjection {
    /// Uncached prompt input tokens.
    pub uncached_input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read prompt tokens.
    pub cache_read_tokens: u64,
    /// Cache-write prompt tokens.
    pub cache_write_tokens: u64,
}

/// Approximate context occupancy for a status display; fields are last-wins
/// records of different moments, not one atomic observation
/// (`projection.ts:32-50`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextPressureProjection {
    /// Provider-reported prompt size of the most recent request.
    pub pressure_tokens: Option<u64>,
    /// Next request's prompt cost: pressure plus surface movement since.
    pub projected_tokens: Option<u64>,
    /// Newest recorded route capacity.
    pub context_window: Option<u64>,
}

/// Heuristic composition of the next request's context; figures will not
/// sum to the provider-anchored projection (`projection.ts:61-68`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextBreakdownProjection {
    /// Heuristic tokens of surviving system messages; 0 when none.
    pub system_tokens: u64,
    /// Heuristic tokens of the newest envelope's tool schemas.
    pub tools_tokens: u64,
    /// Heuristic tokens of every other visible surface node.
    pub message_tokens: u64,
}

/// One durable image occurrence retained for route pricing
/// (`surface-fold.ts:25-26`).
#[derive(Clone, PartialEq)]
pub struct ImageOccurrence {
    /// Attachment reference JSON value.
    pub attachment: JsonValue,
    /// Whether a durable offload decision replaced the bytes.
    pub offloaded: bool,
}

impl fmt::Debug for ImageOccurrence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageOccurrence")
            .field("attachment", &self.attachment)
            .field("offloaded", &self.offloaded)
            .finish()
    }
}

/// One priced surface node with the attachment occurrences route pricing
/// replaces (`surface-fold.ts:16-29`).
#[derive(Clone, PartialEq)]
pub struct MeterSurfaceNode {
    /// Durable sequence number of the surface event.
    pub seq: u64,
    /// Fixed-heuristic price of the node's exact message.
    pub heuristic_tokens: u64,
    /// Structural JSON price replaced when the route projects images.
    pub image_structural_tokens: u64,
    /// Structural JSON price replaced when assembly projects files to text.
    pub file_structural_tokens: u64,
    /// Durable image occurrences in message order.
    pub images: Vec<ImageOccurrence>,
    /// Durable file attachment references in message order.
    pub files: Vec<JsonValue>,
}

impl fmt::Debug for MeterSurfaceNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MeterSurfaceNode")
            .field("seq", &self.seq)
            .field("heuristic_tokens", &self.heuristic_tokens)
            .field("image_structural_tokens", &self.image_structural_tokens)
            .field("file_structural_tokens", &self.file_structural_tokens)
            .field("images", &self.images.len())
            .field("files", &self.files.len())
            .finish()
    }
}

/// Surface placement operation of one event (`surface-fold.ts:104-118`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceOp {
    /// Append at the surface tail.
    Append,
    /// Replace the inclusive seq range already on the surface.
    Replace {
        /// First replaced surface-node seq.
        start_seq: u64,
        /// Last replaced surface-node seq.
        end_seq: u64,
    },
}

/// One surface event distilled for the fold: its derived message (`None`
/// when the event derives none) and placement operation.
#[derive(Clone, PartialEq)]
pub struct SurfaceEventInput {
    /// Durable sequence number of the event.
    pub seq: u64,
    /// Derived model-visible message, when the event projects one.
    pub message: Option<MeterMessage>,
    /// Placement operation.
    pub op: SurfaceOp,
}

impl fmt::Debug for SurfaceEventInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SurfaceEventInput")
            .field("seq", &self.seq)
            .field("message", &self.message)
            .field("op", &self.op)
            .finish()
    }
}

/// Commit position of a surface plan (`surface-fold.ts:40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanTarget {
    /// Append at the tail.
    Append,
    /// Replace the inclusive index range.
    Replace {
        /// First replaced index.
        start_idx: usize,
        /// Last replaced index.
        end_idx: usize,
    },
}

/// One validated surface transition that has not mutated the priced surface
/// yet (`surface-fold.ts:32-41`).
#[derive(Debug, Clone, PartialEq)]
pub struct SurfaceTokenPlan<Node = MeterSurfaceNode> {
    /// Heuristic price of the event's own message; 0 when it derives none.
    pub tokens: u64,
    /// Signed change in the surface total: `tokens` minus anything shadowed.
    pub delta_tokens: i64,
    /// The priced node the commit inserts for this event.
    pub node: Node,
    /// Commit position.
    pub target: PlanTarget,
}

/// Build one priced node from a surface event's derived message
/// (`surface-fold.ts:63-87`); attachment collection is top-level only.
fn analyze_node(seq: u64, message: Option<&MeterMessage>) -> MeterResult<MeterSurfaceNode> {
    let location = "harness-token-meter::analyze_node (surface-fold.ts:64)";
    let Some(message) = message else {
        return Ok(MeterSurfaceNode {
            seq,
            heuristic_tokens: 0,
            image_structural_tokens: 0,
            file_structural_tokens: 0,
            images: Vec::new(),
            files: Vec::new(),
        });
    };
    let heuristic_tokens = estimate_message(message)?;
    let mut images: Vec<ImageOccurrence> = Vec::new();
    let mut files: Vec<JsonValue> = Vec::new();
    let mut image_tokens: u64 = 0;
    let mut file_tokens: u64 = 0;
    for block in &message.content {
        match block {
            MeterBlock::Image {
                attachment,
                offloaded,
            } => {
                if images.len() >= MAX_ATTACHMENTS_PER_NODE {
                    return Err(too_large(
                        location,
                        "images_per_node",
                        MAX_ATTACHMENTS_PER_NODE,
                        images.len() + 1,
                    ));
                }
                image_tokens = add_tokens(
                    image_tokens,
                    estimate_structural_block(block)?,
                    location,
                )?;
                images.push(ImageOccurrence {
                    attachment: attachment.clone(),
                    offloaded: *offloaded,
                });
            }
            MeterBlock::File { attachment } => {
                if files.len() >= MAX_ATTACHMENTS_PER_NODE {
                    return Err(too_large(
                        location,
                        "files_per_node",
                        MAX_ATTACHMENTS_PER_NODE,
                        files.len() + 1,
                    ));
                }
                file_tokens = add_tokens(
                    file_tokens,
                    estimate_structural_block(block)?,
                    location,
                )?;
                files.push(attachment.clone());
            }
            _ => {}
        }
    }
    Ok(MeterSurfaceNode {
        seq,
        heuristic_tokens,
        image_structural_tokens: image_tokens,
        file_structural_tokens: file_tokens,
        images,
        files,
    })
}

/// Validate and price one surface event without mutating the surface
/// (`surface-fold.ts:98-119`). A replacement naming a range absent from
/// `nodes` is log corruption and fails loud.
pub fn plan_surface_tokens(
    nodes: &[MeterSurfaceNode],
    event: &SurfaceEventInput,
) -> MeterResult<SurfaceTokenPlan> {
    let location = "harness-token-meter::plan_surface_tokens (surface-fold.ts:98)";
    if nodes.len() > MAX_SURFACE_NODES {
        return Err(too_large(
            location,
            "surface_nodes",
            MAX_SURFACE_NODES,
            nodes.len(),
        ));
    }
    check_count(event.seq, location)?;
    let node = analyze_node(event.seq, event.message.as_ref())?;
    let tokens = node.heuristic_tokens;
    let delta_of = |removed: u64| -> MeterResult<i64> {
        let delta = tokens as i128 - removed as i128;
        i64::try_from(delta).map_err(|_| overflow(location, format!("delta={delta}")))
    };
    match event.op {
        SurfaceOp::Append => Ok(SurfaceTokenPlan {
            tokens,
            delta_tokens: delta_of(0)?,
            node,
            target: PlanTarget::Append,
        }),
        SurfaceOp::Replace { start_seq, end_seq } => {
            check_count(start_seq, location)?;
            check_count(end_seq, location)?;
            let start_idx = nodes.iter().position(|candidate| candidate.seq == start_seq);
            let end_idx = nodes.iter().position(|candidate| candidate.seq == end_seq);
            let (Some(start_idx), Some(end_idx)) = (start_idx, end_idx) else {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidRange,
                    "replace range present on the current surface",
                    format!(
                        "seq={} range={start_seq}-{end_seq} nodes={}",
                        event.seq,
                        nodes.len()
                    ),
                    location,
                ));
            };
            if start_idx > end_idx {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidRange,
                    "replace start index <= end index",
                    format!(
                        "seq={} range={start_seq}-{end_seq} indices={start_idx}-{end_idx}",
                        event.seq
                    ),
                    location,
                ));
            }
            let mut removed: u64 = 0;
            for candidate in &nodes[start_idx..=end_idx] {
                removed = add_tokens(
                    removed,
                    check_count(candidate.heuristic_tokens, location)?,
                    location,
                )?;
            }
            Ok(SurfaceTokenPlan {
                tokens,
                delta_tokens: delta_of(removed)?,
                node,
                target: PlanTarget::Replace { start_idx, end_idx },
            })
        }
    }
}

/// Apply one validated plan to the priced surface in place
/// (`surface-fold.ts:127-133`). Indices are revalidated before any mutation,
/// so a stale plan cannot leave a half-applied surface behind.
pub fn commit_surface_tokens<Node>(
    nodes: &mut Vec<Node>,
    plan: SurfaceTokenPlan<Node>,
) -> MeterResult<()> {
    let location = "harness-token-meter::commit_surface_tokens (surface-fold.ts:127)";
    match plan.target {
        PlanTarget::Append => {
            if nodes.len() >= MAX_SURFACE_NODES {
                return Err(too_large(
                    location,
                    "surface_nodes",
                    MAX_SURFACE_NODES,
                    nodes.len() + 1,
                ));
            }
            nodes.push(plan.node);
            Ok(())
        }
        PlanTarget::Replace { start_idx, end_idx } => {
            if start_idx > end_idx || end_idx >= nodes.len() {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidRange,
                    "replace indices inside the current surface",
                    format!(
                        "indices={start_idx}-{end_idx} nodes={}",
                        nodes.len()
                    ),
                    location,
                ));
            }
            nodes.drain(start_idx..=end_idx);
            nodes.insert(start_idx, plan.node);
            Ok(())
        }
    }
}

/// Request price of one ordered image occurrence under one exact model
/// route (`llm/types.ts:216-222`).
#[derive(Clone, PartialEq)]
pub struct ImageRequestPrice {
    /// Estimated visual tokens, or 0 when only text represents the image.
    /// Raw JS number; validated as a safe count before use.
    pub visual_tokens: f64,
    /// Model-visible text sent for this occurrence.
    pub text: String,
}

impl fmt::Debug for ImageRequestPrice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageRequestPrice")
            .field("visual_tokens", &self.visual_tokens)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// One surface priced for a request route (`route-pricing.ts:16-21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricedSurface {
    /// Positional nodes carrying route and heuristic prices.
    pub nodes: Vec<TokenSurfaceNode>,
    /// Sum of the route prices across the surface.
    pub surface_tokens: u64,
}

/// Price one ordered surface under its model-request attachment projection
/// (`route-pricing.ts:32-76`). `pricing` answers one price per image
/// occurrence in surface order; a mismatched count fails loud. `file_text`
/// is the exact file-handle projection used by request assembly.
pub fn price_surface(
    nodes: &[MeterSurfaceNode],
    pricing: Option<&dyn Fn(&[ImageOccurrence]) -> Vec<ImageRequestPrice>>,
    file_text: Option<&dyn Fn(&JsonValue) -> String>,
) -> MeterResult<PricedSurface> {
    let location = "harness-token-meter::price_surface (route-pricing.ts:32)";
    if nodes.len() > MAX_SURFACE_NODES {
        return Err(too_large(
            location,
            "surface_nodes",
            MAX_SURFACE_NODES,
            nodes.len(),
        ));
    }
    let mut total_images: usize = 0;
    let mut total_files: usize = 0;
    for node in nodes {
        check_count(node.seq, location)?;
        check_count(node.heuristic_tokens, location)?;
        check_count(node.image_structural_tokens, location)?;
        check_count(node.file_structural_tokens, location)?;
        if node.images.len() > MAX_ATTACHMENTS_PER_NODE
            || node.files.len() > MAX_ATTACHMENTS_PER_NODE
        {
            return Err(too_large(
                location,
                "attachments_per_node",
                MAX_ATTACHMENTS_PER_NODE,
                node.images.len().max(node.files.len()),
            ));
        }
        total_images = total_images.checked_add(node.images.len()).ok_or_else(|| {
            too_large(location, "total_images", MAX_TOTAL_ATTACHMENTS, usize::MAX)
        })?;
        total_files = total_files.checked_add(node.files.len()).ok_or_else(|| {
            too_large(location, "total_files", MAX_TOTAL_ATTACHMENTS, usize::MAX)
        })?;
        if total_images > MAX_TOTAL_ATTACHMENTS || total_files > MAX_TOTAL_ATTACHMENTS {
            return Err(too_large(
                location,
                "total_attachments",
                MAX_TOTAL_ATTACHMENTS,
                total_images.max(total_files),
            ));
        }
    }
    let has_files = file_text.is_some() && total_files > 0;
    if (pricing.is_none() || total_images == 0) && !has_files {
        let mut surface_tokens: u64 = 0;
        let mut public_nodes = Vec::with_capacity(nodes.len());
        for node in nodes {
            surface_tokens = add_tokens(surface_tokens, node.heuristic_tokens, location)?;
            public_nodes.push(TokenSurfaceNode {
                seq: node.seq,
                tokens: node.heuristic_tokens,
                heuristic_tokens: node.heuristic_tokens,
            });
        }
        return Ok(PricedSurface {
            nodes: public_nodes,
            surface_tokens,
        });
    }
    let prices: Vec<ImageRequestPrice> = match pricing {
        None => Vec::new(),
        Some(price_images) => {
            let images: Vec<ImageOccurrence> =
                nodes.iter().flat_map(|node| node.images.iter().cloned()).collect();
            let answered = price_images(&images);
            if answered.len() != images.len() {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::RoutePricingMismatch,
                    format!("{} prices for {} occurrences", images.len(), images.len()),
                    format!("{} prices", answered.len()),
                    location,
                ));
            }
            answered
        }
    };
    let mut cursor: usize = 0;
    let mut surface_tokens: u64 = 0;
    let mut public_nodes = Vec::with_capacity(nodes.len());
    for node in nodes {
        let mut tokens: i128 = node.heuristic_tokens as i128;
        if let Some(file_text) = file_text {
            if !node.files.is_empty() {
                tokens -= node.file_structural_tokens as i128;
                for file in &node.files {
                    tokens += estimate_text_block(&file_text(file), location)? as i128;
                }
            }
        }
        if pricing.is_some() && !node.images.is_empty() {
            tokens -= node.image_structural_tokens as i128;
            for _ in 0..node.images.len() {
                let price = prices.get(cursor).ok_or_else(|| {
                    TokenMeterError::new(
                        TokenMeterErrorCode::RoutePricingMismatch,
                        "one price per image occurrence",
                        format!("cursor={cursor} prices={}", prices.len()),
                        location,
                    )
                })?;
                cursor += 1;
                let visual = parse_safe_count(price.visual_tokens).ok_or_else(|| {
                    TokenMeterError::new(
                        TokenMeterErrorCode::InvalidCount,
                        "visualTokens is a finite non-negative safe integer",
                        "visualTokens is fractional, negative, non-finite or unsafe",
                        location,
                    )
                })?;
                tokens += visual as i128;
                tokens += estimate_text_block(&price.text, location)? as i128;
            }
        }
        if tokens < 0 || tokens > MAX_SAFE_INTEGER as i128 {
            return Err(TokenMeterError::new(
                TokenMeterErrorCode::InconsistentSurface,
                "route price within 0..=MAX_SAFE_INTEGER",
                format!("seq={} tokens={tokens}", node.seq),
                location,
            ));
        }
        let tokens = tokens as u64;
        surface_tokens = add_tokens(surface_tokens, tokens, location)?;
        public_nodes.push(TokenSurfaceNode {
            seq: node.seq,
            tokens,
            heuristic_tokens: node.heuristic_tokens,
        });
    }
    Ok(PricedSurface {
        nodes: public_nodes,
        surface_tokens,
    })
}

/// One provider/model route that contributed a billed request attempt
/// (`turn-usage.ts:7-10`).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct TurnTokenUsageRoute {
    /// Provider route key.
    pub provider: String,
    /// Model id.
    pub model: String,
}

impl fmt::Debug for TurnTokenUsageRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TurnTokenUsageRoute")
            .field("provider_len", &self.provider.len())
            .field("model_len", &self.model.len())
            .finish()
    }
}

/// Exact provider-reported token accounting for every attempt in one
/// completed turn (`turn-usage.ts:13-27`). Optional buckets are present
/// only when every attempt reported them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnTokenUsage {
    /// Sum of uncached prompt input across all attempts.
    pub uncached_input_tokens: u64,
    /// Sum of output across all attempts.
    pub output_tokens: u64,
    /// Exact aggregate prompt plus output total across all attempts.
    pub total_tokens: u64,
    /// Present only when every attempt reported the bucket.
    pub cache_read_tokens: Option<u64>,
    /// Present only when every attempt reported the bucket.
    pub cache_write_tokens: Option<u64>,
    /// Output subset, present only when every attempt reported it.
    pub reasoning_tokens: Option<u64>,
    /// Present only when every billed attempt has provider/model attribution.
    pub routes: Option<Vec<TurnTokenUsageRoute>>,
}

/// One turn-local durable event distilled for [`derive_turn_token_usage`].
/// Stream usage samples are the last `usage` chunk of the event's stream
/// (`turn-usage.ts:77-79`), extracted by the caller.
#[derive(Clone, PartialEq)]
pub enum TurnEvent {
    /// `turn/start`.
    TurnStart {
        /// Turn number.
        turn: u64,
    },
    /// `turn/end`.
    TurnEnd {
        /// Turn number.
        turn: u64,
    },
    /// `step/start`.
    StepStart {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `step/end`.
    StepEnd {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `assistant/attempt` settlement with its last stream usage sample.
    AssistantAttempt {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
        /// Last stream usage sample, when the stream reported one.
        stream_usage: Option<RawTokenUsage>,
    },
    /// `assistant/message` settlement.
    AssistantMessage {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
        /// Final message usage, when reported (wins over the stream sample).
        usage: Option<RawTokenUsage>,
        /// Last stream usage sample, when the stream reported one.
        stream_usage: Option<RawTokenUsage>,
        /// Provider attribution from the message source.
        provider: String,
        /// Model attribution from the message source.
        model: String,
    },
    /// `llm/retry` scheduling record.
    LlmRetry {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `llm/retry-started` record.
    LlmRetryStarted {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// Any other durable event; ignored inside a well-formed turn window.
    Other,
}

impl fmt::Debug for TurnEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TurnStart { turn } => {
                f.debug_struct("TurnStart").field("turn", turn).finish()
            }
            Self::TurnEnd { turn } => f.debug_struct("TurnEnd").field("turn", turn).finish(),
            Self::StepStart { turn, step } => f
                .debug_struct("StepStart")
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::StepEnd { turn, step } => f
                .debug_struct("StepEnd")
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::AssistantAttempt {
                turn,
                step,
                stream_usage,
            } => f
                .debug_struct("AssistantAttempt")
                .field("turn", turn)
                .field("step", step)
                .field("has_stream_usage", &stream_usage.is_some())
                .finish(),
            Self::AssistantMessage {
                turn,
                step,
                usage,
                stream_usage,
                provider,
                model,
            } => f
                .debug_struct("AssistantMessage")
                .field("turn", turn)
                .field("step", step)
                .field("has_usage", &usage.is_some())
                .field("has_stream_usage", &stream_usage.is_some())
                .field("provider_len", &provider.len())
                .field("model_len", &model.len())
                .finish(),
            Self::LlmRetry { turn, step } => f
                .debug_struct("LlmRetry")
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::LlmRetryStarted { turn, step } => f
                .debug_struct("LlmRetryStarted")
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::Other => write!(f, "Other"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedAttempt {
    input_tokens: u64,
    output_tokens: u64,
    total_tokens: u64,
    cache_read_tokens: Option<u64>,
    cache_write_tokens: Option<u64>,
    reasoning_tokens: Option<u64>,
    route: Option<TurnTokenUsageRoute>,
}

#[derive(Debug, Clone, PartialEq)]
enum AttemptState {
    Idle,
    Open {
        turn: u64,
        step: u64,
        sample: Option<RawTokenUsage>,
    },
    FinishClosed {
        turn: u64,
        step: u64,
    },
    Settled {
        turn: u64,
        step: u64,
        by_retry: bool,
    },
}

impl AttemptState {
    fn coords(&self) -> Option<(u64, u64)> {
        match self {
            Self::Idle => None,
            Self::Open { turn, step, .. }
            | Self::FinishClosed { turn, step }
            | Self::Settled { turn, step, .. } => Some((*turn, *step)),
        }
    }
    fn same_attempt(&self, turn: u64, step: u64) -> bool {
        self.coords() == Some((turn, step))
    }
}

/// `safeSum` (`turn-usage.ts:63-70`): `None` once the running total leaves
/// the safe-integer range.
fn safe_sum(values: impl IntoIterator<Item = u64>) -> Option<u64> {
    let mut total: u64 = 0;
    for value in values {
        total = total.checked_add(value)?;
        if total > MAX_SAFE_INTEGER {
            return None;
        }
    }
    Some(total)
}

fn message_route(provider: &str, model: &str) -> Option<TurnTokenUsageRoute> {
    // Upstream requires both non-empty (`turn-usage.ts:72-75`); Bar v2 also
    // caps route string bytes, treating overlong routes as unattributed.
    if provider.is_empty()
        || model.is_empty()
        || provider.len() > MAX_ROUTE_BYTES
        || model.len() > MAX_ROUTE_BYTES
    {
        return None;
    }
    Some(TurnTokenUsageRoute {
        provider: provider.to_string(),
        model: model.to_string(),
    })
}

/// Validate one attempt's usage into exact buckets (`turn-usage.ts:81-124`).
fn normalize_usage(
    usage: &RawTokenUsage,
    route: Option<TurnTokenUsageRoute>,
) -> Option<NormalizedAttempt> {
    let input_tokens = parse_safe_count(usage.input_tokens)?;
    let output_tokens = parse_safe_count(usage.output_tokens)?;
    let cache_read_tokens = match usage.cache_read_tokens {
        None => None,
        Some(raw) => Some(parse_safe_count(raw)?),
    };
    let cache_write_tokens = match usage.cache_write_tokens {
        None => None,
        Some(raw) => Some(parse_safe_count(raw)?),
    };
    let reasoning_tokens = match usage.reasoning_tokens {
        None => None,
        Some(raw) => {
            let parsed = parse_safe_count(raw)?;
            if parsed > output_tokens {
                return None;
            }
            Some(parsed)
        }
    };
    let known_prompt = safe_sum(
        [Some(input_tokens), cache_read_tokens, cache_write_tokens]
            .into_iter()
            .flatten(),
    )?;
    let exact_total = match usage.total_tokens {
        Some(raw_total) => {
            let total_tokens = parse_safe_count(raw_total)?;
            let exact_prompt = total_tokens.checked_sub(output_tokens)?;
            if exact_prompt < known_prompt {
                return None;
            }
            if cache_read_tokens.is_some()
                && cache_write_tokens.is_some()
                && exact_prompt != known_prompt
            {
                return None;
            }
            total_tokens
        }
        None => {
            // An exact total is derivable only when both cache buckets are
            // present (`turn-usage.ts:108-113`).
            if cache_read_tokens.is_none() || cache_write_tokens.is_none() {
                return None;
            }
            safe_sum([known_prompt, output_tokens])?
        }
    };
    Some(NormalizedAttempt {
        input_tokens,
        output_tokens,
        total_tokens: exact_total,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
        route,
    })
}

/// Aggregate normalized attempts (`turn-usage.ts:126-159`).
fn aggregate_attempts(attempts: &[NormalizedAttempt]) -> Option<TurnTokenUsage> {
    if attempts.is_empty() {
        return None;
    }
    let uncached_input_tokens = safe_sum(attempts.iter().map(|attempt| attempt.input_tokens))?;
    let output_tokens = safe_sum(attempts.iter().map(|attempt| attempt.output_tokens))?;
    let total_tokens = safe_sum(attempts.iter().map(|attempt| attempt.total_tokens))?;
    // A present cache bucket is bounded by exact prompt, and reasoning by
    // output, so safe required aggregates imply safe optional sums; the
    // checked sum still guards the boundary.
    let optional_sum = |pick: fn(&NormalizedAttempt) -> Option<u64>| -> Option<u64> {
        let mut values = Vec::with_capacity(attempts.len());
        for attempt in attempts {
            values.push(pick(attempt)?);
        }
        safe_sum(values)
    };
    let cache_read_tokens = optional_sum(|attempt| attempt.cache_read_tokens);
    let cache_write_tokens = optional_sum(|attempt| attempt.cache_write_tokens);
    let reasoning_tokens = optional_sum(|attempt| attempt.reasoning_tokens);
    let routes = if attempts.iter().all(|attempt| attempt.route.is_some()) {
        let mut unique: Vec<TurnTokenUsageRoute> = Vec::new();
        for attempt in attempts {
            if let Some(route) = &attempt.route {
                if !unique.contains(route) {
                    unique.push(route.clone());
                }
            }
        }
        Some(unique)
    } else {
        None
    };
    Some(TurnTokenUsage {
        uncached_input_tokens,
        output_tokens,
        total_tokens,
        cache_read_tokens,
        cache_write_tokens,
        reasoning_tokens,
        routes,
    })
}

fn close_open(
    state: &AttemptState,
    attempts: &mut Vec<NormalizedAttempt>,
    route: Option<TurnTokenUsageRoute>,
) -> bool {
    let AttemptState::Open { sample, .. } = state else {
        return false;
    };
    let Some(sample) = sample else {
        return false;
    };
    let Some(normalized) = normalize_usage(sample, route) else {
        return false;
    };
    attempts.push(normalized);
    true
}

/// Fold one complete turn's durable attempt lifecycle into exact token
/// accounting (`turn-usage.ts:178-278`). No attempt is inferred from a usage
/// sample: any missing lifecycle boundary, incomplete attempt usage, unsafe
/// count, or contradictory exact total makes the whole disclosure
/// unavailable (`None`, fail-closed).
pub fn derive_turn_token_usage(events: &[TurnEvent]) -> Option<TurnTokenUsage> {
    if events.len() > MAX_TURN_EVENTS {
        return None;
    }
    let mut state = AttemptState::Idle;
    let mut attempts: Vec<NormalizedAttempt> = Vec::new();
    let mut turn: Option<u64> = None;
    let mut saw_end = false;
    let mut invalid = false;

    for event in events {
        if invalid {
            break;
        }
        // Coordinates beyond the safe range cannot come from a JS log.
        let coords_ok = match event {
            TurnEvent::TurnStart { turn } | TurnEvent::TurnEnd { turn } => {
                *turn <= MAX_SAFE_INTEGER
            }
            TurnEvent::StepStart { turn, step }
            | TurnEvent::StepEnd { turn, step }
            | TurnEvent::AssistantAttempt { turn, step, .. }
            | TurnEvent::AssistantMessage { turn, step, .. }
            | TurnEvent::LlmRetry { turn, step }
            | TurnEvent::LlmRetryStarted { turn, step } => {
                *turn <= MAX_SAFE_INTEGER && *step <= MAX_SAFE_INTEGER
            }
            TurnEvent::Other => true,
        };
        if !coords_ok {
            invalid = true;
            break;
        }
        if let TurnEvent::TurnStart { turn: started } = event {
            if turn.is_some() || state != AttemptState::Idle {
                invalid = true;
            } else {
                turn = Some(*started);
            }
            continue;
        }
        let Some(current_turn) = turn else {
            invalid = true;
            break;
        };
        if let TurnEvent::TurnEnd { turn: ended } = event {
            if *ended != current_turn || state != AttemptState::Idle || saw_end {
                invalid = true;
            } else {
                saw_end = true;
            }
            continue;
        }
        if saw_end {
            invalid = true;
            break;
        }
        match event {
            TurnEvent::TurnStart { .. } | TurnEvent::TurnEnd { .. } => {
                invalid = true;
            }
            TurnEvent::StepStart {
                turn: event_turn,
                step,
            } => {
                if *event_turn != current_turn || state != AttemptState::Idle {
                    invalid = true;
                } else {
                    state = AttemptState::Open {
                        turn: current_turn,
                        step: *step,
                        sample: None,
                    };
                }
            }
            TurnEvent::LlmRetryStarted {
                turn: event_turn,
                step,
            } => {
                let settled_by_retry = matches!(
                    state,
                    AttemptState::Settled { by_retry: true, .. }
                );
                if *event_turn != current_turn
                    || !settled_by_retry
                    || !state.same_attempt(*event_turn, *step)
                {
                    invalid = true;
                } else {
                    state = AttemptState::Open {
                        turn: current_turn,
                        step: *step,
                        sample: None,
                    };
                }
            }
            TurnEvent::AssistantAttempt {
                turn: event_turn,
                step,
                stream_usage,
            } => {
                // A finished attempt without a retry record is followed by
                // the step's next attempt (`turn-usage.ts:226-229`).
                if let AttemptState::FinishClosed { turn, step } = state {
                    state = AttemptState::Open {
                        turn,
                        step,
                        sample: None,
                    };
                }
                if *event_turn != current_turn
                    || !matches!(state, AttemptState::Open { .. })
                    || !state.same_attempt(*event_turn, *step)
                {
                    invalid = true;
                    continue;
                }
                let previous_sample = match &state {
                    AttemptState::Open { sample, .. } => *sample,
                    _ => None,
                };
                state = AttemptState::Open {
                    turn: current_turn,
                    step: *step,
                    sample: stream_usage.or(previous_sample),
                };
                if !close_open(&state, &mut attempts, None) {
                    invalid = true;
                } else {
                    state = AttemptState::FinishClosed {
                        turn: current_turn,
                        step: *step,
                    };
                }
            }
            TurnEvent::AssistantMessage {
                turn: event_turn,
                step,
                usage,
                stream_usage,
                provider,
                model,
            } => {
                if let AttemptState::FinishClosed { turn, step } = state {
                    state = AttemptState::Open {
                        turn,
                        step,
                        sample: None,
                    };
                }
                if *event_turn != current_turn
                    || !matches!(state, AttemptState::Open { .. })
                    || !state.same_attempt(*event_turn, *step)
                {
                    invalid = true;
                    continue;
                }
                if let Some(sample) = usage.or(*stream_usage) {
                    if let AttemptState::Open { sample: slot, .. } = &mut state {
                        *slot = Some(sample);
                    }
                }
                if !close_open(&state, &mut attempts, message_route(provider, model)) {
                    invalid = true;
                } else {
                    state = AttemptState::Settled {
                        turn: current_turn,
                        step: *step,
                        by_retry: false,
                    };
                }
            }
            TurnEvent::LlmRetry {
                turn: event_turn,
                step,
            } => {
                if *event_turn != current_turn
                    || state == AttemptState::Idle
                    || !state.same_attempt(*event_turn, *step)
                {
                    invalid = true;
                    continue;
                }
                if matches!(state, AttemptState::Settled { .. })
                    || (matches!(state, AttemptState::Open { .. })
                        && !close_open(&state, &mut attempts, None))
                {
                    invalid = true;
                }
                if !invalid {
                    state = AttemptState::Settled {
                        turn: current_turn,
                        step: *step,
                        by_retry: true,
                    };
                }
            }
            TurnEvent::StepEnd {
                turn: event_turn,
                step,
            } => {
                if *event_turn != current_turn
                    || state == AttemptState::Idle
                    || !state.same_attempt(*event_turn, *step)
                {
                    invalid = true;
                    continue;
                }
                if matches!(state, AttemptState::Open { .. })
                    && !close_open(&state, &mut attempts, None)
                {
                    invalid = true;
                }
                if !invalid {
                    state = AttemptState::Idle;
                }
            }
            TurnEvent::Other => {}
        }
    }

    if invalid || !saw_end || state != AttemptState::Idle {
        return None;
    }
    aggregate_attempts(&attempts)
}

/// One armed shadow price: heuristic tokens of the surface range the
/// immediately following event replaces (`surface-projection.ts:19-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowPriceClaim {
    /// Declared inclusive first surface-node seq of the priced range.
    pub start: u64,
    /// Declared inclusive last surface-node seq of the priced range.
    pub end: u64,
    /// Heuristic tokens of the priced range under the fixed estimator.
    pub tokens: u64,
}

/// One event distilled for the bounded surface folds.
#[derive(Clone, PartialEq)]
pub enum SurfaceProjectionEvent {
    /// `compaction/summary` or `compaction/prune` metering event: arms a
    /// shadow-price claim for the immediately following replacement.
    Compaction {
        /// Inclusive first shadowed surface-node seq.
        start: u64,
        /// Inclusive last shadowed surface-node seq.
        end: u64,
        /// Heuristic tokens of the shadowed range.
        tokens: u64,
    },
    /// A surface event with its derived message (`None` derives no message).
    Surface {
        /// Durable sequence number of the event.
        seq: u64,
        /// Placement operation.
        op: SurfaceOp,
        /// Derived model-visible message, when projected.
        message: Option<MeterMessage>,
    },
    /// Any non-surface, non-compaction event; expires an armed claim.
    NonSurface,
}

impl fmt::Debug for SurfaceProjectionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compaction { start, end, tokens } => f
                .debug_struct("Compaction")
                .field("start", start)
                .field("end", end)
                .field("tokens", tokens)
                .finish(),
            Self::Surface { seq, op, message } => f
                .debug_struct("Surface")
                .field("seq", seq)
                .field("op", op)
                .field("message", message)
                .finish(),
            Self::NonSurface => write!(f, "NonSurface"),
        }
    }
}

/// One event's effect on a running surface-token total
/// (`surface-projection.ts:29-34`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceTokensFold {
    /// Signed change in the surface total; 0 for events off the surface.
    pub delta_tokens: i64,
    /// Claim to carry into the next event; `None` when none survives.
    pub claim: Option<ShadowPriceClaim>,
}

/// Fold one committed event onto a running surface-token total
/// (`surface-projection.ts:54-86`). A shadow-price event arms a claim; any
/// other event expires it, and a surface `replace` consumes the claim
/// naming its exact range. A replace with no claim folds with zero delta
/// (historical replay degrades to drift); an armed claim for another range
/// fails loud.
pub fn fold_surface_projection(
    claim: Option<ShadowPriceClaim>,
    event: &SurfaceProjectionEvent,
) -> MeterResult<SurfaceTokensFold> {
    let location = "harness-token-meter::fold_surface_projection (surface-projection.ts:54)";
    match event {
        SurfaceProjectionEvent::Compaction { start, end, tokens } => Ok(SurfaceTokensFold {
            delta_tokens: 0,
            claim: Some(ShadowPriceClaim {
                start: check_count(*start, location)?,
                end: check_count(*end, location)?,
                tokens: check_count(*tokens, location)?,
            }),
        }),
        SurfaceProjectionEvent::NonSurface => Ok(SurfaceTokensFold {
            delta_tokens: 0,
            claim: None,
        }),
        SurfaceProjectionEvent::Surface { seq, op, message } => {
            check_count(*seq, location)?;
            let tokens = match message {
                None => 0,
                Some(message) => estimate_message(message)?,
            };
            match op {
                SurfaceOp::Append => Ok(SurfaceTokensFold {
                    delta_tokens: i64::try_from(tokens)
                        .map_err(|_| overflow(location, format!("tokens={tokens}")))?,
                    claim: None,
                }),
                SurfaceOp::Replace { start_seq, end_seq } => {
                    check_count(*start_seq, location)?;
                    check_count(*end_seq, location)?;
                    let Some(claim) = claim else {
                        // Pre-protocol replacement: bounded state cannot
                        // reconstruct the replaced price; fold neutrally.
                        return Ok(SurfaceTokensFold {
                            delta_tokens: 0,
                            claim: None,
                        });
                    };
                    if claim.start != *start_seq || claim.end != *end_seq {
                        return Err(TokenMeterError::new(
                            TokenMeterErrorCode::ClaimMismatch,
                            "replace range equals the armed shadow-price claim",
                            format!(
                                "seq={seq} range={start_seq}-{end_seq} claim={}-{}",
                                claim.start, claim.end
                            ),
                            location,
                        ));
                    }
                    let delta = tokens as i128 - claim.tokens as i128;
                    Ok(SurfaceTokensFold {
                        delta_tokens: i64::try_from(delta)
                            .map_err(|_| overflow(location, format!("delta={delta}")))?,
                        claim: None,
                    })
                }
            }
        }
    }
}

/// Last same-step usage sample retained for replacement accounting
/// (`usage-projection.ts:58-62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastUsageSample {
    /// Turn of the sampled attempt.
    pub turn: u64,
    /// Step of the sampled attempt.
    pub step: u64,
    /// Buckets contributed by the sample.
    pub buckets: TokenUsageProjection,
}

/// `tokenUsage` fold state (`usage-projection.ts:56-65`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TokenUsageState {
    /// Cumulative disjoint buckets across the complete log.
    pub totals: TokenUsageProjection,
    /// Replaceable last sample of the current step, when open.
    pub last: Option<LastUsageSample>,
}

/// One event distilled for the `tokenUsage` fold. `sample` is the usage
/// the settlement reports (`usage-projection.ts:81-86`: final message usage
/// wins, else the last stream usage chunk), extracted by the caller.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum TokenUsageEvent {
    /// `llm/retry-started`: closes the replacement slot for its step.
    RetryStarted {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `assistant/message` or `assistant/attempt` settlement.
    Assistant {
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
        /// Reported usage sample, when any.
        sample: Option<RawTokenUsage>,
        /// Whether an attempt's stream reached its `finish` chunk, closing
        /// the replacement slot so the next attempt adds to the total.
        attempt_finished: bool,
    },
    /// Any other event; no effect.
    Other,
}

fn buckets_from(usage: &RawTokenUsage, location: &'static str) -> MeterResult<TokenUsageProjection> {
    let required = |raw: f64| -> MeterResult<u64> {
        parse_safe_count(raw).ok_or_else(|| {
            TokenMeterError::new(
                TokenMeterErrorCode::InvalidCount,
                "usage buckets are finite non-negative safe integers",
                "a usage bucket is fractional, negative, non-finite or unsafe",
                location,
            )
        })
    };
    let optional = |raw: Option<f64>| -> MeterResult<u64> {
        match raw {
            None => Ok(0),
            Some(value) => required(value),
        }
    };
    Ok(TokenUsageProjection {
        uncached_input_tokens: required(usage.input_tokens)?,
        output_tokens: required(usage.output_tokens)?,
        cache_read_tokens: optional(usage.cache_read_tokens)?,
        cache_write_tokens: optional(usage.cache_write_tokens)?,
    })
}

impl TokenUsageState {
    /// Initial fold state (`usage-projection.ts:116`).
    pub fn init() -> Self {
        Self::default()
    }

    /// Fold one event (`usage-projection.ts:117-146`); returns whether the
    /// state changed. Invalid samples fail closed without mutating state.
    pub fn apply(&mut self, event: &TokenUsageEvent) -> MeterResult<bool> {
        let location = "harness-token-meter::TokenUsageState::apply (usage-projection.ts:117)";
        match event {
            TokenUsageEvent::Other => Ok(false),
            TokenUsageEvent::RetryStarted { turn, step } => {
                check_count(*turn, location)?;
                check_count(*step, location)?;
                if self
                    .last
                    .is_some_and(|last| last.turn == *turn && last.step == *step)
                {
                    self.last = None;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            TokenUsageEvent::Assistant {
                turn,
                step,
                sample,
                attempt_finished,
            } => {
                check_count(*turn, location)?;
                check_count(*step, location)?;
                let Some(sample) = sample else {
                    return Ok(false);
                };
                let buckets = buckets_from(sample, location)?;
                let previous = self
                    .last
                    .filter(|last| last.turn == *turn && last.step == *step)
                    .map(|last| last.buckets);
                let last = if *attempt_finished {
                    None
                } else {
                    Some(LastUsageSample {
                        turn: *turn,
                        step: *step,
                        buckets,
                    })
                };
                if previous == Some(buckets) {
                    // Identical restated sample: only a finishing attempt
                    // still closes the slot (`usage-projection.ts:140`).
                    if last.is_none() && self.last.is_some() {
                        self.last = None;
                        return Ok(true);
                    }
                    return Ok(false);
                }
                let replace = |total: u64, prev: Option<u64>, next: u64| -> MeterResult<u64> {
                    total
                        .checked_sub(prev.unwrap_or(0))
                        .and_then(|value| value.checked_add(next))
                        .ok_or_else(|| overflow(location, format!("total={total} next={next}")))
                };
                let totals = TokenUsageProjection {
                    uncached_input_tokens: replace(
                        self.totals.uncached_input_tokens,
                        previous.map(|p| p.uncached_input_tokens),
                        buckets.uncached_input_tokens,
                    )?,
                    output_tokens: replace(
                        self.totals.output_tokens,
                        previous.map(|p| p.output_tokens),
                        buckets.output_tokens,
                    )?,
                    cache_read_tokens: replace(
                        self.totals.cache_read_tokens,
                        previous.map(|p| p.cache_read_tokens),
                        buckets.cache_read_tokens,
                    )?,
                    cache_write_tokens: replace(
                        self.totals.cache_write_tokens,
                        previous.map(|p| p.cache_write_tokens),
                        buckets.cache_write_tokens,
                    )?,
                };
                self.totals = totals;
                self.last = last;
                Ok(true)
            }
        }
    }

    /// Wire view: the cumulative totals (`usage-projection.ts:147`).
    pub const fn view(&self) -> TokenUsageProjection {
        self.totals
    }
}

/// `contextPressure` fold state (`usage-projection.ts:89-102`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContextPressureState {
    /// Newest recorded route capacity.
    pub context_window: Option<u64>,
    /// Newest provider prompt pressure.
    pub pressure_tokens: Option<u64>,
    /// Running heuristic surface total.
    pub surface_tokens: u64,
    /// Surface total when the pressure sample was taken.
    pub sampled_surface_tokens: Option<u64>,
    /// Armed shadow-price claim, when the previous event metered a range.
    pub claim: Option<ShadowPriceClaim>,
}

/// One event distilled for the `contextPressure` fold.
#[derive(Clone, PartialEq)]
pub struct ContextPressureEvent {
    /// Surface-fold view of the event (compaction/surface/non-surface).
    pub surface: SurfaceProjectionEvent,
    /// `Some` only for `request/context`: the recorded capacity, itself
    /// optional when the route advertises none (`usage-projection.ts:179-189`).
    pub context_window: Option<Option<f64>>,
    /// Usage the event reports, when any (`usage-projection.ts:81-86`).
    pub usage: Option<RawTokenUsage>,
}

impl fmt::Debug for ContextPressureEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextPressureEvent")
            .field("surface", &self.surface)
            .field("has_context_window_record", &self.context_window.is_some())
            .field("has_usage", &self.usage.is_some())
            .finish()
    }
}

impl ContextPressureState {
    /// Initial fold state (`usage-projection.ts:175`).
    pub fn init() -> Self {
        Self::default()
    }

    /// Fold one event (`usage-projection.ts:176-205`); returns whether the
    /// state changed. A usage sample is stamped before the same event joins
    /// the surface, so an assistant message anchors against the surface its
    /// own request saw. Failures leave the state unmutated.
    pub fn apply(&mut self, event: &ContextPressureEvent) -> MeterResult<bool> {
        let location =
            "harness-token-meter::ContextPressureState::apply (usage-projection.ts:176)";
        let fold = fold_surface_projection(self.claim, &event.surface)?;
        let mut next = *self;
        if let Some(recorded) = event.context_window {
            let context_window = match recorded {
                None => None,
                Some(raw) => {
                    let parsed = parse_safe_count(raw).filter(|value| *value > 0).ok_or_else(
                        || {
                            TokenMeterError::new(
                                TokenMeterErrorCode::InvalidCount,
                                "contextWindow is a positive safe integer",
                                "contextWindow is fractional, non-positive, non-finite or unsafe",
                                location,
                            )
                        },
                    )?;
                    Some(parsed)
                }
            };
            next.context_window = context_window;
        }
        if let Some(usage) = &event.usage {
            let pressure = pressure_tokens_from_usage(usage).ok_or_else(|| {
                TokenMeterError::new(
                    TokenMeterErrorCode::InvalidCount,
                    "usage buckets are finite non-negative safe integers",
                    "a usage bucket is fractional, negative, non-finite or unsafe",
                    location,
                )
            })?;
            if next.pressure_tokens != Some(pressure)
                || next.sampled_surface_tokens != Some(next.surface_tokens)
            {
                next.pressure_tokens = Some(pressure);
                next.sampled_surface_tokens = Some(next.surface_tokens);
            }
        }
        if fold.delta_tokens != 0 {
            let surface = next.surface_tokens as i128 + fold.delta_tokens as i128;
            if surface < 0 || surface > u64::MAX as i128 {
                return Err(overflow(
                    location,
                    format!(
                        "surface={} delta={}",
                        next.surface_tokens, fold.delta_tokens
                    ),
                ));
            }
            next.surface_tokens = surface as u64;
        }
        next.claim = fold.claim;
        let changed = next != *self;
        *self = next;
        Ok(changed)
    }

    /// Wire view (`usage-projection.ts:207-214`): projected pressure clamps
    /// at zero when heuristic error drives it below.
    pub fn view(&self) -> ContextPressureProjection {
        let projected_tokens = match (self.pressure_tokens, self.sampled_surface_tokens) {
            (Some(pressure), Some(sampled)) => {
                let projected =
                    pressure as i128 + self.surface_tokens as i128 - sampled as i128;
                Some(projected.max(0).min(u64::MAX as i128) as u64)
            }
            _ => None,
        };
        ContextPressureProjection {
            pressure_tokens: self.pressure_tokens,
            projected_tokens,
            context_window: self.context_window,
        }
    }
}

/// One surviving system-message node and its heuristic price
/// (`breakdown-projection.ts:30-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemNode {
    /// Surface seq of the system message.
    pub seq: u64,
    /// Heuristic price of the system message.
    pub tokens: u64,
}

/// Shadow price armed for the breakdown fold, additionally naming the
/// surviving system prompts inside the replaced range
/// (`breakdown-projection.ts:40-45`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakdownClaim {
    /// Inclusive first shadowed surface-node seq.
    pub start: u64,
    /// Inclusive last shadowed surface-node seq.
    pub end: u64,
    /// Heuristic tokens of the shadowed range.
    pub tokens: u64,
    /// Surviving system seqs inside the shadowed range.
    pub system_seqs: Vec<u64>,
}

/// `contextBreakdown` fold state (`breakdown-projection.ts:48-54`): the
/// surviving system prompts, one running surface total, an armed claim,
/// and the published breakdown. State size follows system prompts, not
/// message count.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextBreakdownState {
    /// Surviving system nodes in surface order.
    pub systems: Vec<SystemNode>,
    /// Running heuristic surface total.
    pub surface_tokens: u64,
    /// Armed shadow-price claim, when the previous event metered a range.
    pub claim: Option<BreakdownClaim>,
    /// Published composition figures.
    pub breakdown: ContextBreakdownProjection,
}

/// One event distilled for the `contextBreakdown` fold.
#[derive(Clone, PartialEq)]
pub enum BreakdownEvent {
    /// `compaction/summary` or `compaction/prune` metering event.
    Compaction {
        /// Inclusive first shadowed surface-node seq.
        start: u64,
        /// Inclusive last shadowed surface-node seq.
        end: u64,
        /// Heuristic tokens of the shadowed range.
        tokens: u64,
        /// Every shadowed surface seq (`shadowedSeqs`).
        shadowed_seqs: Vec<u64>,
    },
    /// `request/header`: canonical envelope tool schemas, when present.
    RequestHeader {
        /// Tool schemas of the canonical header, when recorded.
        tools: Option<Vec<JsonValue>>,
    },
    /// A surface event with its derived message.
    Surface {
        /// Durable sequence number of the event.
        seq: u64,
        /// Placement operation.
        op: SurfaceOp,
        /// Derived model-visible message, when projected.
        message: Option<MeterMessage>,
        /// Whether the event is a `system/message`.
        is_system: bool,
    },
    /// Any other event; expires an armed claim.
    Other,
}

impl fmt::Debug for BreakdownEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Compaction {
                start,
                end,
                tokens,
                shadowed_seqs,
            } => f
                .debug_struct("Compaction")
                .field("start", start)
                .field("end", end)
                .field("tokens", tokens)
                .field("shadowed_seqs", &shadowed_seqs.len())
                .finish(),
            Self::RequestHeader { tools } => f
                .debug_struct("RequestHeader")
                .field("tools", &tools.as_ref().map(|tools| tools.len()))
                .finish(),
            Self::Surface {
                seq,
                op,
                message,
                is_system,
            } => f
                .debug_struct("Surface")
                .field("seq", seq)
                .field("op", op)
                .field("message", message)
                .field("is_system", is_system)
                .finish(),
            Self::Other => write!(f, "Other"),
        }
    }
}

impl ContextBreakdownState {
    /// Initial fold state (`breakdown-projection.ts:149-153`).
    pub fn init() -> Self {
        Self::default()
    }

    /// Publish totals after a surface placement (`breakdown-projection.ts:119-127`):
    /// surface and message figures clamp at zero.
    fn with_totals(
        &mut self,
        systems: Vec<SystemNode>,
        surface_tokens: i128,
        location: &'static str,
    ) -> MeterResult<()> {
        let surface = surface_tokens.max(0);
        if surface > MAX_SAFE_INTEGER as i128 {
            return Err(overflow(location, format!("surface={surface}")));
        }
        let mut system_tokens: u64 = 0;
        for system in &systems {
            system_tokens = add_tokens(system_tokens, system.tokens, location)?;
        }
        let surface_tokens = surface as u64;
        self.systems = systems;
        self.surface_tokens = surface_tokens;
        self.breakdown = ContextBreakdownProjection {
            system_tokens,
            tools_tokens: self.breakdown.tools_tokens,
            message_tokens: surface_tokens.saturating_sub(system_tokens),
        };
        Ok(())
    }

    /// Fold one event (`breakdown-projection.ts:154-179`); returns whether
    /// the state changed. Failures leave the state unmutated.
    pub fn apply(&mut self, event: &BreakdownEvent) -> MeterResult<bool> {
        let location =
            "harness-token-meter::ContextBreakdownState::apply (breakdown-projection.ts:154)";
        let mut next = self.clone();
        match event {
            BreakdownEvent::Compaction {
                start,
                end,
                tokens,
                shadowed_seqs,
            } => {
                check_count(*start, location)?;
                check_count(*end, location)?;
                check_count(*tokens, location)?;
                if shadowed_seqs.len() > MAX_SHADOWED_SEQS {
                    return Err(too_large(
                        location,
                        "shadowed_seqs",
                        MAX_SHADOWED_SEQS,
                        shadowed_seqs.len(),
                    ));
                }
                let shadowed: HashSet<u64> = shadowed_seqs.iter().copied().collect();
                next.claim = Some(BreakdownClaim {
                    start: *start,
                    end: *end,
                    tokens: *tokens,
                    system_seqs: next
                        .systems
                        .iter()
                        .filter(|system| shadowed.contains(&system.seq))
                        .map(|system| system.seq)
                        .collect(),
                });
            }
            BreakdownEvent::RequestHeader { tools } => {
                // A claim prices only the event immediately after its
                // metering event; the header expires it.
                next.claim = None;
                next.breakdown.tools_tokens = estimate_tools_tokens(tools.as_deref())?;
            }
            BreakdownEvent::Other => {
                next.claim = None;
            }
            BreakdownEvent::Surface {
                seq,
                op,
                message,
                is_system,
            } => {
                check_count(*seq, location)?;
                let tokens = match message {
                    None => 0,
                    Some(message) => estimate_message(message)?,
                };
                let claim = next.claim.take();
                let node = SystemNode {
                    seq: *seq,
                    tokens,
                };
                match op {
                    SurfaceOp::Append => {
                        let mut systems = next.systems.clone();
                        if *is_system {
                            if systems.len() >= MAX_SYSTEM_NODES {
                                return Err(too_large(
                                    location,
                                    "system_nodes",
                                    MAX_SYSTEM_NODES,
                                    systems.len() + 1,
                                ));
                            }
                            systems.push(node);
                        }
                        let surface = next.surface_tokens as i128 + tokens as i128;
                        next.with_totals(systems, surface, location)?;
                    }
                    SurfaceOp::Replace { start_seq, end_seq } => {
                        check_count(*start_seq, location)?;
                        check_count(*end_seq, location)?;
                        if let Some(claim) = claim {
                            if claim.start != *start_seq || claim.end != *end_seq {
                                return Err(TokenMeterError::new(
                                    TokenMeterErrorCode::ClaimMismatch,
                                    "replace range equals the armed shadow-price claim",
                                    format!(
                                        "seq={seq} range={start_seq}-{end_seq} claim={}-{}",
                                        claim.start, claim.end
                                    ),
                                    location,
                                ));
                            }
                            if *is_system {
                                return Err(TokenMeterError::new(
                                    TokenMeterErrorCode::ClaimMismatch,
                                    "metered replacement is not a system message",
                                    format!("seq={seq} range={start_seq}-{end_seq}"),
                                    location,
                                ));
                            }
                            let shadowed: HashSet<u64> =
                                claim.system_seqs.iter().copied().collect();
                            let systems: Vec<SystemNode> = next
                                .systems
                                .iter()
                                .copied()
                                .filter(|system| !shadowed.contains(&system.seq))
                                .collect();
                            let surface = next.surface_tokens as i128 + tokens as i128
                                - claim.tokens as i128;
                            next.with_totals(systems, surface, location)?;
                        } else {
                            // Unmetered replacement: only a single surviving
                            // system node can be repriced from bounded state;
                            // anything else folds at zero delta
                            // (`breakdown-projection.ts:105-115`).
                            let index = if start_seq == end_seq {
                                next.systems
                                    .iter()
                                    .position(|system| system.seq == *start_seq)
                            } else {
                                None
                            };
                            match index {
                                None => {
                                    let systems = next.systems.clone();
                                    let surface = next.surface_tokens as i128;
                                    next.with_totals(systems, surface, location)?;
                                }
                                Some(index) => {
                                    let replaced = next.systems[index];
                                    let mut systems = next.systems.clone();
                                    if *is_system {
                                        systems[index] = node;
                                    } else {
                                        systems.remove(index);
                                    }
                                    let surface = next.surface_tokens as i128
                                        + tokens as i128
                                        - replaced.tokens as i128;
                                    next.with_totals(systems, surface, location)?;
                                }
                            }
                        }
                    }
                }
            }
        }
        let changed = next != *self;
        *self = next;
        Ok(changed)
    }

    /// Wire view: the composition figures (`breakdown-projection.ts:182`).
    pub const fn view(&self) -> ContextBreakdownProjection {
        self.breakdown
    }
}

/// One open step's coordinates (`measurement-projection.ts:112`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepCoord {
    /// Turn number.
    pub turn: u64,
    /// Step number.
    pub step: u64,
}

/// Latest successful call's anchor facts (`measurement-projection.ts:113-117`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeasurementAnchor {
    /// Header seq in force for the anchored call, when any.
    pub header_seq: Option<u64>,
    /// Heuristic price of the assistant output.
    pub assistant_tokens: u64,
    /// Provider usage, present only when it anchored under a header.
    pub usage: Option<RawTokenUsage>,
}

/// `tokenMeasurement` fold state (`measurement-projection.ts:110-122`):
/// fixed-size recovery facts, independent of session and surface length.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MeasurementState {
    /// Seq of the newest request header, when recorded.
    pub header_seq: Option<u64>,
    /// The one open step, when inside a step boundary.
    pub step_start: Option<StepCoord>,
    /// Latest successful call's anchor facts.
    pub anchor: Option<MeasurementAnchor>,
    /// First event seq the fold rejected, latched for error reporting.
    pub invalid_seq: Option<u64>,
}

impl MeasurementState {
    /// Initial fold state (`measurement-projection.ts:176`).
    pub fn init() -> Self {
        Self::default()
    }
}

/// One event distilled for the measurement fold. Canonical-header
/// validation (`canonicalHeader`, `measurement-projection.ts:134`) and
/// stream assembly (`assembleAssistantStream`, `:157`) are caller work:
/// `stream_blocks` carries the assembled assistant blocks and `message`
/// the derived event message.
#[derive(Clone, PartialEq)]
pub enum MeasurementEvent {
    /// `request/header` with a caller-validated canonical envelope.
    RequestHeader {
        /// Event seq.
        seq: u64,
    },
    /// `step/start`.
    StepStart {
        /// Event seq.
        seq: u64,
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `step/end`.
    StepEnd {
        /// Event seq.
        seq: u64,
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
    },
    /// `assistant/message` settlement.
    AssistantMessage {
        /// Event seq.
        seq: u64,
        /// Turn number.
        turn: u64,
        /// Step number.
        step: u64,
        /// Final message usage, when reported.
        usage: Option<RawTokenUsage>,
        /// Assembled stream blocks of the assistant output.
        stream_blocks: Vec<MeterBlock>,
        /// Derived event message, when projected.
        message: Option<MeterMessage>,
    },
    /// Any other event; no effect.
    Other {
        /// Event seq.
        seq: u64,
    },
}

impl MeasurementEvent {
    /// Durable sequence number of the event.
    pub const fn seq(&self) -> u64 {
        match self {
            Self::RequestHeader { seq }
            | Self::StepStart { seq, .. }
            | Self::StepEnd { seq, .. }
            | Self::AssistantMessage { seq, .. }
            | Self::Other { seq } => *seq,
        }
    }
}

impl fmt::Debug for MeasurementEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RequestHeader { seq } => {
                f.debug_struct("RequestHeader").field("seq", seq).finish()
            }
            Self::StepStart { seq, turn, step } => f
                .debug_struct("StepStart")
                .field("seq", seq)
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::StepEnd { seq, turn, step } => f
                .debug_struct("StepEnd")
                .field("seq", seq)
                .field("turn", turn)
                .field("step", step)
                .finish(),
            Self::AssistantMessage {
                seq,
                turn,
                step,
                usage,
                stream_blocks,
                message,
            } => f
                .debug_struct("AssistantMessage")
                .field("seq", seq)
                .field("turn", turn)
                .field("step", step)
                .field("has_usage", &usage.is_some())
                .field("stream_blocks", &stream_blocks.len())
                .field("message", message)
                .finish(),
            Self::Other { seq } => f.debug_struct("Other").field("seq", seq).finish(),
        }
    }
}

/// Advance one measurement prefix without mutating its previous state
/// (`measurement-projection.ts:131-169`).
pub fn advance_measurement(
    state: &MeasurementState,
    event: &MeasurementEvent,
) -> MeterResult<MeasurementState> {
    let location = "harness-token-meter::advance_measurement (measurement-projection.ts:131)";
    check_count(event.seq(), location)?;
    let mut next = *state;
    match event {
        MeasurementEvent::RequestHeader { seq } => {
            next.header_seq = Some(*seq);
        }
        MeasurementEvent::StepStart { seq, turn, step } => {
            check_count(*turn, location)?;
            check_count(*step, location)?;
            if let Some(open) = state.step_start {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidState,
                    "step/start only after the previous step ended",
                    format!(
                        "seq={seq} open_turn={} open_step={}",
                        open.turn, open.step
                    ),
                    location,
                ));
            }
            next.step_start = Some(StepCoord {
                turn: *turn,
                step: *step,
            });
        }
        MeasurementEvent::StepEnd { seq, turn, step } => {
            check_count(*turn, location)?;
            check_count(*step, location)?;
            if state.step_start
                != Some(StepCoord {
                    turn: *turn,
                    step: *step,
                })
            {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidState,
                    "step/end matches the open step/start",
                    format!("seq={seq} turn={turn} step={step}"),
                    location,
                ));
            }
            next.step_start = None;
        }
        MeasurementEvent::AssistantMessage {
            seq,
            turn,
            step,
            usage,
            stream_blocks,
            message,
        } => {
            check_count(*turn, location)?;
            check_count(*step, location)?;
            if state.step_start
                != Some(StepCoord {
                    turn: *turn,
                    step: *step,
                })
            {
                return Err(TokenMeterError::new(
                    TokenMeterErrorCode::InvalidState,
                    "assistant/message inside its step boundary",
                    format!("seq={seq} turn={turn} step={step}"),
                    location,
                ));
            }
            let (assistant_tokens, anchor_usage) =
                if usage.is_some() && state.header_seq.is_some() {
                    let tokens = if stream_blocks.is_empty() {
                        0
                    } else {
                        add_tokens(
                            estimate_content(stream_blocks)?,
                            ROLE_OVERHEAD,
                            location,
                        )?
                    };
                    (tokens, *usage)
                } else {
                    let tokens = match message {
                        None => 0,
                        Some(message) => estimate_message(message)?,
                    };
                    (tokens, None)
                };
            next.anchor = Some(MeasurementAnchor {
                header_seq: state.header_seq,
                assistant_tokens,
                usage: anchor_usage,
            });
        }
        MeasurementEvent::Other { .. } => {}
    }
    Ok(next)
}

/// Projection `apply` wrapper (`measurement-projection.ts:177-186`): the
/// first rejected position latches into `invalid_seq` instead of blocking
/// unrelated projection units; `measure` replays there to report the
/// original error. Returns whether the state changed.
pub fn apply_measurement(
    state: &mut MeasurementState,
    event: &MeasurementEvent,
) -> MeterResult<bool> {
    if state.invalid_seq.is_some() {
        return Ok(false);
    }
    match advance_measurement(state, event) {
        Ok(next) => {
            let changed = next != *state;
            *state = next;
            Ok(changed)
        }
        Err(_) => {
            state.invalid_seq = Some(event.seq());
            Ok(true)
        }
    }
}

/// Anchor facts for baseline selection (`index.ts:158-175`), distilled
/// from the measurement fold and the anchor surface repricing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AnchorFacts {
    /// Heuristic price of the anchored assistant output.
    pub assistant_tokens: u64,
    /// Provider usage of the anchored call, when it anchored.
    pub usage: Option<RawTokenUsage>,
}

/// Select the measurement baseline and assemble the snapshot
/// (`index.ts:160-194`). Provider usage is reused only when the anchored
/// envelope matches the effective header (`header_matches_anchor`, caller
/// compares canonical headers) and its total is no lower than the full
/// route-priced anchor; otherwise the envelope and surface are repriced.
/// `anchor_surface_tokens` is the anchor snapshot repriced under the same
/// route as `priced`, required exactly when an anchor matches.
#[allow(clippy::too_many_arguments)]
pub fn measure_baseline(
    log_revision: u64,
    priced: &PricedSurface,
    tools_tokens: u64,
    header_present: bool,
    header_matches_anchor: bool,
    anchor: Option<&AnchorFacts>,
    anchor_surface_tokens: Option<u64>,
) -> MeterResult<TokenMeasurement> {
    let location = "harness-token-meter::measure_baseline (index.ts:150)";
    check_count(log_revision, location)?;
    check_count(tools_tokens, location)?;
    check_count(priced.surface_tokens, location)?;
    if priced.nodes.len() > MAX_SURFACE_NODES {
        return Err(too_large(
            location,
            "surface_nodes",
            MAX_SURFACE_NODES,
            priced.nodes.len(),
        ));
    }
    let mut node_sum: u64 = 0;
    for node in &priced.nodes {
        check_count(node.seq, location)?;
        check_count(node.heuristic_tokens, location)?;
        node_sum = add_tokens(node_sum, check_count(node.tokens, location)?, location)?;
    }
    if node_sum != priced.surface_tokens {
        return Err(TokenMeterError::new(
            TokenMeterErrorCode::InconsistentSurface,
            "surface_tokens equals the sum of node prices",
            format!(
                "surface_tokens={} node_sum={node_sum}",
                priced.surface_tokens
            ),
            location,
        ));
    }
    let (baseline, surface_delta_tokens) = if let (Some(anchor), true) =
        (anchor, header_matches_anchor)
    {
        check_count(anchor.assistant_tokens, location)?;
        let anchor_surface = anchor_surface_tokens.ok_or_else(|| {
            TokenMeterError::new(
                TokenMeterErrorCode::InvalidState,
                "anchor surface repriced under the measured route",
                "anchor_surface_tokens absent for a matching anchor",
                location,
            )
        })?;
        check_count(anchor_surface, location)?;
        let anchor_total = add_tokens(anchor_surface, anchor.assistant_tokens, location)?;
        let estimated_anchor = add_tokens(tools_tokens, anchor_total, location)?;
        // Signed heuristic deltas stay conservative only from an anchor at
        // least as large as the matching full heuristic price.
        let baseline = match anchor.usage.as_ref().and_then(usage_tokens) {
            Some(usage_total) if usage_total >= estimated_anchor => {
                TokenMeasurementBaseline::Usage {
                    tokens: usage_total,
                    usage: anchor.usage.unwrap_or(RawTokenUsage::new(0.0, 0.0)),
                }
            }
            _ => TokenMeasurementBaseline::Estimated {
                tokens: estimated_anchor,
            },
        };
        let delta = priced.surface_tokens as i128 - anchor_surface as i128;
        let delta = i64::try_from(delta)
            .map_err(|_| overflow(location, format!("delta={delta}")))?;
        (baseline, delta)
    } else if !header_present && priced.surface_tokens == 0 {
        (TokenMeasurementBaseline::None, 0)
    } else {
        (
            TokenMeasurementBaseline::Estimated {
                tokens: add_tokens(tools_tokens, priced.surface_tokens, location)?,
            },
            0,
        )
    };
    let total = (baseline.tokens() as i128 + surface_delta_tokens as i128).max(0);
    Ok(TokenMeasurement {
        log_revision,
        baseline,
        surface_delta_tokens,
        total_tokens: total as u64,
        surface_tokens: priced.surface_tokens,
        nodes: priced.nodes.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_block(text: &str) -> MeterBlock {
        MeterBlock::Text {
            text: text.to_string(),
        }
    }

    fn user(text: &str) -> MeterMessage {
        MeterMessage::text(MeterRole::User, text)
    }

    fn image_block(offloaded: bool) -> MeterBlock {
        MeterBlock::Image {
            attachment: JsonValue::object([(
                "attachmentId",
                JsonValue::String("a".to_string()),
            )]),
            offloaded,
        }
    }

    fn usage() -> RawTokenUsage {
        RawTokenUsage {
            input_tokens: 100.0,
            output_tokens: 20.0,
            total_tokens: Some(170.0),
            cache_read_tokens: Some(50.0),
            cache_write_tokens: None,
            reasoning_tokens: None,
        }
    }

    fn turn_message(
        usage: Option<RawTokenUsage>,
        stream_usage: Option<RawTokenUsage>,
        provider: &str,
        model: &str,
        step: u64,
    ) -> TurnEvent {
        TurnEvent::AssistantMessage {
            turn: 1,
            step,
            usage,
            stream_usage,
            provider: provider.to_string(),
            model: model.to_string(),
        }
    }

    fn complete_attempt(middle: Vec<TurnEvent>) -> Vec<TurnEvent> {
        let mut events = vec![
            TurnEvent::TurnStart { turn: 1 },
            TurnEvent::StepStart { turn: 1, step: 1 },
        ];
        events.extend(middle);
        events.push(TurnEvent::StepEnd { turn: 1, step: 1 });
        events.push(TurnEvent::TurnEnd { turn: 1 });
        events
    }

    #[test]
    fn estimate_content_matches_upstream_shapes() {
        assert_eq!(estimate_content(&[]).unwrap(), 0);
        assert_eq!(estimate_content(&[text_block("abcd")]).unwrap(), 5);
        assert_eq!(estimate_content(&[text_block("")]).unwrap(), 4);
        assert_eq!(
            estimate_content(&[MeterBlock::Reasoning {
                text: "abcdefgh".to_string()
            }])
            .unwrap(),
            6
        );
        assert_eq!(
            estimate_content(&[MeterBlock::ToolCall {
                id: "c".to_string(),
                name: "bash".to_string(),
                arguments: "{\"a\":1}".to_string(),
            }])
            .unwrap(),
            7
        );
        // Unknown merge-extended block: structural JSON price.
        let unknown = JsonValue::object([
            ("type", JsonValue::String("mystery".to_string())),
            ("payload", JsonValue::String("abc".to_string())),
        ]);
        assert_eq!(
            estimate_content(&[MeterBlock::Structural { value: unknown }]).unwrap(),
            13
        );
        assert_eq!(estimate_message(&user("abcd")).unwrap(), 9);
        assert_eq!(
            estimate_message(&MeterMessage::new(MeterRole::Assistant, vec![])).unwrap(),
            ROLE_OVERHEAD
        );
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn estimate_counts_utf16_units_not_utf8_bytes() {
        // CJK: 4 UTF-16 units (12 UTF-8 bytes) -> ceil(4/4)+4.
        assert_eq!(estimate_content(&[text_block("你好世界")]).unwrap(), 5);
        // Astral emoji: surrogate pairs, 2 units each.
        assert_eq!(estimate_content(&[text_block("🐾🐾")]).unwrap(), 5);
        assert_eq!(estimate_content(&[text_block("a🐾b")]).unwrap(), 5);
        assert_eq!(estimate_content(&[text_block("你好世界你")]).unwrap(), 6);
    }

    #[test]
    fn estimate_system_message_trims_joins_and_prices_non_text() {
        let system = |content: Vec<MeterBlock>| MeterMessage::new(MeterRole::System, content);
        assert_eq!(estimate_system_message(&system(vec![])).unwrap(), 0);
        assert_eq!(
            estimate_system_message(&system(vec![text_block(" \n ")])).unwrap(),
            0
        );
        assert_eq!(
            estimate_system_message(&system(vec![text_block("abcdefgh")])).unwrap(),
            6
        );
        assert_eq!(
            estimate_system_message(&system(vec![
                text_block(" abcd "),
                text_block("efgh")
            ]))
            .unwrap(),
            estimate_system_message(&system(vec![text_block("abcd\n\nefgh")])).unwrap()
        );
        assert_eq!(
            estimate_message(&system(vec![text_block("abcdefgh")])).unwrap(),
            6
        );
        // Non-text block keeps whole-JSON length: 4 + 2 + 50 chars.
        assert_eq!(
            estimate_system_message(&system(vec![text_block("abcd"), image_block(false)]))
                .unwrap(),
            18
        );
        // Offload mark is part of the whole JSON here, unlike the
        // reference-only structural price.
        assert_eq!(
            estimate_system_message(&system(vec![image_block(true)])).unwrap(),
            21
        );
        assert_eq!(estimate_structural_block(&image_block(true)).unwrap(), 17);
        assert_eq!(estimate_structural_block(&image_block(false)).unwrap(), 17);
    }

    #[test]
    fn estimate_tools_and_caps_fail_closed() {
        assert_eq!(estimate_tools_tokens(None).unwrap(), 0);
        assert_eq!(estimate_tools_tokens(Some(&[])).unwrap(), 0);
        let tools = vec![JsonValue::object([(
            "name",
            JsonValue::String("read".to_string()),
        )])];
        assert_eq!(estimate_tools_tokens(Some(&tools)).unwrap(), 9);

        let huge = "x".repeat(MAX_TEXT_BYTES + 1);
        let err = estimate_content(&[text_block(&huge)]).unwrap_err();
        assert_eq!(err.code, TokenMeterErrorCode::InputTooLarge);
        let many = vec![text_block(""); MAX_BLOCKS_PER_MESSAGE + 1];
        assert_eq!(
            estimate_content(&many).unwrap_err().code,
            TokenMeterErrorCode::InputTooLarge
        );
        // Deeply nested structural JSON and non-finite floats are rejected.
        let mut deep = JsonValue::Null;
        for _ in 0..(MAX_JSON_DEPTH + 2) {
            deep = JsonValue::Array(vec![deep]);
        }
        assert!(estimate_structural_block(&MeterBlock::Structural { value: deep }).is_err());
        let nan = MeterBlock::Structural {
            value: JsonValue::Float(f64::NAN),
        };
        assert_eq!(
            estimate_structural_block(&nan).unwrap_err().code,
            TokenMeterErrorCode::InvalidCount
        );
    }

    #[test]
    fn config_keys_and_error_shape() {
        assert_eq!(validate_config_keys(&[]).unwrap(), TokenMeterConfig);
        let err = validate_config_keys(&["secretkey"]).unwrap_err();
        assert_eq!(err.code, TokenMeterErrorCode::UnknownConfigKey);
        assert!(!format!("{err:?}").contains("secretkey"));
        assert_eq!(
            TokenMeterErrorCode::parse(err.code.as_str()),
            Some(err.code)
        );
        let harness = err.into_harness_error();
        assert_eq!(harness.code, ErrorCode::InvalidInput);
        assert!(!harness.expected.is_empty() && !harness.fix_hint.is_empty());
    }

    #[test]
    fn safe_count_and_usage_sums_reject_non_finite() {
        assert_eq!(parse_safe_count(0.0), Some(0));
        assert_eq!(parse_safe_count(-0.0), Some(0));
        assert_eq!(parse_safe_count(MAX_SAFE_INTEGER as f64), Some(MAX_SAFE_INTEGER));
        for bad in [
            -1.0,
            1.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            (MAX_SAFE_INTEGER + 1) as f64,
        ] {
            assert_eq!(parse_safe_count(bad), None, "{bad}");
        }
        assert_eq!(usage_tokens(&usage()), Some(170));
        assert_eq!(pressure_tokens_from_usage(&usage()), Some(150));
        let mut bad = usage();
        bad.cache_read_tokens = Some(f64::NAN);
        assert_eq!(usage_tokens(&bad), None);
        assert_eq!(pressure_tokens_from_usage(&bad), None);
    }

    #[test]
    fn surface_plan_and_commit_replace_range() {
        let mut nodes: Vec<MeterSurfaceNode> = Vec::new();
        for seq in 0..2 {
            let plan = plan_surface_tokens(
                &nodes,
                &SurfaceEventInput {
                    seq,
                    message: Some(user("abcdefgh")),
                    op: SurfaceOp::Append,
                },
            )
            .unwrap();
            assert_eq!(plan.tokens, 10);
            assert_eq!(plan.delta_tokens, 10);
            commit_surface_tokens(&mut nodes, plan).unwrap();
        }
        let plan = plan_surface_tokens(
            &nodes,
            &SurfaceEventInput {
                seq: 2,
                message: Some(user("abcd")),
                op: SurfaceOp::Replace {
                    start_seq: 0,
                    end_seq: 1,
                },
            },
        )
        .unwrap();
        assert_eq!(plan.delta_tokens, -11);
        commit_surface_tokens(&mut nodes, plan).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].seq, 2);
        assert_eq!(nodes[0].heuristic_tokens, 9);

        // Absent range fails loud; stale commit indices do not mutate.
        let err = plan_surface_tokens(
            &nodes,
            &SurfaceEventInput {
                seq: 3,
                message: None,
                op: SurfaceOp::Replace {
                    start_seq: 0,
                    end_seq: 9,
                },
            },
        )
        .unwrap_err();
        assert_eq!(err.code, TokenMeterErrorCode::InvalidRange);
        let stale: SurfaceTokenPlan<MeterSurfaceNode> = SurfaceTokenPlan {
            tokens: 0,
            delta_tokens: 0,
            node: nodes[0].clone(),
            target: PlanTarget::Replace {
                start_idx: 0,
                end_idx: 5,
            },
        };
        assert!(commit_surface_tokens(&mut nodes, stale).is_err());
        assert_eq!(nodes.len(), 1);
    }

    fn priced_node() -> MeterSurfaceNode {
        let message = MeterMessage::new(
            MeterRole::User,
            vec![
                text_block("abcd"),
                image_block(false),
                MeterBlock::File {
                    attachment: JsonValue::object([(
                        "name",
                        JsonValue::String("f".to_string()),
                    )]),
                },
            ],
        );
        let plan = plan_surface_tokens(
            &[],
            &SurfaceEventInput {
                seq: 7,
                message: Some(message),
                op: SurfaceOp::Append,
            },
        )
        .unwrap();
        assert_eq!(plan.node.heuristic_tokens, 41);
        assert_eq!(plan.node.image_structural_tokens, 17);
        assert_eq!(plan.node.file_structural_tokens, 15);
        plan.node
    }

    #[test]
    fn route_pricing_replaces_image_and_file_prices() {
        let nodes = vec![priced_node()];
        let heuristic = price_surface(&nodes, None, None).unwrap();
        assert_eq!(heuristic.surface_tokens, 41);
        assert_eq!(heuristic.nodes[0].tokens, 41);

        let file_only = price_surface(
            &nodes,
            None,
            Some(&|_: &JsonValue| "file handle text".to_string()),
        )
        .unwrap();
        assert_eq!(file_only.surface_tokens, 34);

        let routed = price_surface(
            &nodes,
            Some(&|images: &[ImageOccurrence]| {
                assert_eq!(images.len(), 1);
                vec![ImageRequestPrice {
                    visual_tokens: 100.0,
                    text: "img".to_string(),
                }]
            }),
            Some(&|_: &JsonValue| "file handle text".to_string()),
        )
        .unwrap();
        assert_eq!(routed.surface_tokens, 122);
        assert_eq!(routed.nodes[0].heuristic_tokens, 41);
    }

    #[test]
    fn route_pricing_mismatch_and_bad_visual_tokens_fail() {
        let nodes = vec![priced_node()];
        let err = price_surface(&nodes, Some(&|_| Vec::new()), None).unwrap_err();
        assert_eq!(err.code, TokenMeterErrorCode::RoutePricingMismatch);
        for visual in [f64::NAN, f64::INFINITY, -1.0, 1.5] {
            let err = price_surface(
                &nodes,
                Some(&move |_| {
                    vec![ImageRequestPrice {
                        visual_tokens: visual,
                        text: String::new(),
                    }]
                }),
                None,
            )
            .unwrap_err();
            assert_eq!(err.code, TokenMeterErrorCode::InvalidCount, "{visual}");
        }
        assert_eq!(price_surface(&[], None, None).unwrap().surface_tokens, 0);
    }

    #[test]
    fn turn_usage_preserves_authoritative_totals() {
        let mut sample = usage();
        sample.cache_write_tokens = Some(0.0);
        sample.reasoning_tokens = Some(8.0);
        let result = derive_turn_token_usage(&complete_attempt(vec![turn_message(
            Some(sample),
            Some(sample),
            "deepseek",
            "deepseek-chat",
            1,
        )]))
        .unwrap();
        assert_eq!(result.uncached_input_tokens, 100);
        assert_eq!(result.output_tokens, 20);
        assert_eq!(result.total_tokens, 170);
        assert_eq!(result.cache_read_tokens, Some(50));
        assert_eq!(result.cache_write_tokens, Some(0));
        assert_eq!(result.reasoning_tokens, Some(8));
        assert_eq!(
            result.routes,
            Some(vec![TurnTokenUsageRoute {
                provider: "deepseek".to_string(),
                model: "deepseek-chat".to_string(),
            }])
        );
        assert!(!format!("{:?}", result.routes).contains("deepseek"));
    }

    #[test]
    fn turn_usage_derives_total_only_with_both_cache_buckets() {
        let derived = RawTokenUsage {
            input_tokens: 10.0,
            output_tokens: 4.0,
            total_tokens: None,
            cache_read_tokens: Some(2.0),
            cache_write_tokens: Some(1.0),
            reasoning_tokens: None,
        };
        let result = derive_turn_token_usage(&complete_attempt(vec![turn_message(
            Some(derived),
            None,
            "p",
            "m",
            1,
        )]))
        .unwrap();
        assert_eq!(result.total_tokens, 17);

        let mut missing = derived;
        missing.cache_write_tokens = None;
        assert_eq!(
            derive_turn_token_usage(&complete_attempt(vec![turn_message(
                Some(missing),
                None,
                "p",
                "m",
                1,
            )])),
            None
        );
    }

    #[test]
    fn turn_usage_final_usage_wins_and_stream_sample_survives() {
        let final_usage = RawTokenUsage {
            input_tokens: 30.0,
            output_tokens: 5.0,
            total_tokens: Some(45.0),
            cache_read_tokens: Some(10.0),
            cache_write_tokens: None,
            reasoning_tokens: None,
        };
        let result = derive_turn_token_usage(&complete_attempt(vec![turn_message(
            Some(final_usage),
            Some(usage()),
            "p",
            "m",
            1,
        )]))
        .unwrap();
        assert_eq!(result.total_tokens, 45);

        let result = derive_turn_token_usage(&complete_attempt(vec![turn_message(
            None,
            Some(usage()),
            "p",
            "m",
            1,
        )]))
        .unwrap();
        assert_eq!(result.total_tokens, 170);
    }

    #[test]
    fn turn_usage_counts_retries_and_refinished_attempts() {
        let second = RawTokenUsage {
            input_tokens: 40.0,
            output_tokens: 10.0,
            total_tokens: Some(70.0),
            cache_read_tokens: Some(20.0),
            cache_write_tokens: None,
            reasoning_tokens: None,
        };
        let attempt = TurnEvent::AssistantAttempt {
            turn: 1,
            step: 1,
            stream_usage: Some(usage()),
        };
        let retried = derive_turn_token_usage(&complete_attempt(vec![
            attempt.clone(),
            TurnEvent::LlmRetry { turn: 1, step: 1 },
            TurnEvent::LlmRetryStarted { turn: 1, step: 1 },
            turn_message(Some(second), None, "p", "m", 1),
        ]))
        .unwrap();
        assert_eq!(retried.total_tokens, 240);
        assert_eq!(retried.cache_read_tokens, Some(70));
        assert_eq!(retried.routes, None);

        // Finished attempts resent without a retry record each count.
        let resent = derive_turn_token_usage(&complete_attempt(vec![
            attempt.clone(),
            attempt,
            turn_message(Some(second), None, "p", "m", 1),
        ]))
        .unwrap();
        assert_eq!(resent.total_tokens, 410);

        // A scheduled retry that never started invents no attempt, and
        // step/end closes the finish-closed attempt.
        let scheduled = derive_turn_token_usage(&complete_attempt(vec![
            TurnEvent::AssistantAttempt {
                turn: 1,
                step: 1,
                stream_usage: Some(usage()),
            },
            TurnEvent::LlmRetry { turn: 1, step: 1 },
        ]))
        .unwrap();
        assert_eq!(scheduled.total_tokens, 170);
    }

    #[test]
    fn turn_usage_fails_closed_on_bad_counts_and_lifecycle() {
        let mut cases: Vec<RawTokenUsage> = Vec::new();
        let mut push = |mutate: &dyn Fn(&mut RawTokenUsage)| {
            let mut sample = usage();
            mutate(&mut sample);
            cases.push(sample);
        };
        push(&|s| s.input_tokens = -1.0);
        push(&|s| s.output_tokens = 1.5);
        push(&|s| s.input_tokens = f64::NAN);
        push(&|s| s.output_tokens = f64::INFINITY);
        push(&|s| s.total_tokens = Some((MAX_SAFE_INTEGER + 1) as f64));
        push(&|s| s.cache_read_tokens = Some(-1.0));
        push(&|s| s.reasoning_tokens = Some(21.0));
        push(&|s| s.total_tokens = Some(160.0));
        push(&|s| {
            s.total_tokens = Some(171.0);
            s.cache_write_tokens = Some(0.0);
        });
        push(&|s| {
            s.input_tokens = MAX_SAFE_INTEGER as f64;
            s.output_tokens = 0.0;
            s.total_tokens = Some(MAX_SAFE_INTEGER as f64);
            s.cache_read_tokens = Some(1.0);
        });
        for sample in cases {
            assert_eq!(
                derive_turn_token_usage(&complete_attempt(vec![turn_message(
                    Some(sample),
                    None,
                    "p",
                    "m",
                    1,
                )])),
                None,
                "{sample:?}"
            );
        }
        // Missing step boundary, missing usage, empty turn, trailing events.
        assert_eq!(
            derive_turn_token_usage(&[
                TurnEvent::TurnStart { turn: 1 },
                turn_message(Some(usage()), None, "p", "m", 1),
                TurnEvent::TurnEnd { turn: 1 },
            ]),
            None
        );
        assert_eq!(
            derive_turn_token_usage(&complete_attempt(vec![turn_message(
                None, None, "p", "m", 1
            )])),
            None
        );
        assert_eq!(
            derive_turn_token_usage(&[
                TurnEvent::TurnStart { turn: 1 },
                TurnEvent::TurnEnd { turn: 1 },
            ]),
            None
        );
        let mut trailing = complete_attempt(vec![turn_message(
            Some(usage()),
            None,
            "p",
            "m",
            1,
        )]);
        trailing.push(TurnEvent::Other);
        assert_eq!(derive_turn_token_usage(&trailing), None);
        assert_eq!(
            derive_turn_token_usage(&vec![TurnEvent::Other; MAX_TURN_EVENTS + 1]),
            None
        );
        assert_eq!(derive_turn_token_usage(&[]), None);
    }

    #[test]
    fn turn_usage_omits_optionals_and_dedups_routes() {
        let events = vec![
            TurnEvent::TurnStart { turn: 1 },
            TurnEvent::StepStart { turn: 1, step: 1 },
            turn_message(Some(usage()), None, "deepseek", "chat", 1),
            TurnEvent::StepEnd { turn: 1, step: 1 },
            TurnEvent::StepStart { turn: 1, step: 2 },
            turn_message(Some(usage()), None, "deepseek", "chat", 2),
            TurnEvent::StepEnd { turn: 1, step: 2 },
            TurnEvent::TurnEnd { turn: 1 },
        ];
        let result = derive_turn_token_usage(&events).unwrap();
        assert_eq!(result.total_tokens, 340);
        assert_eq!(result.routes.as_ref().map(|routes| routes.len()), Some(1));
        assert_eq!(result.cache_write_tokens, None);
        assert_eq!(result.reasoning_tokens, None);

        // One unattributed attempt drops routes entirely.
        let mut events = events;
        if let TurnEvent::AssistantMessage { provider, .. } = &mut events[5] {
            provider.clear();
        }
        assert_eq!(derive_turn_token_usage(&events).unwrap().routes, None);
    }

    #[test]
    fn turn_usage_aggregation_overflow_fails_closed() {
        let half = (MAX_SAFE_INTEGER / 2 + 1) as f64;
        let sample = RawTokenUsage {
            input_tokens: 0.0,
            output_tokens: 0.0,
            total_tokens: Some(half),
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
        };
        let events = vec![
            TurnEvent::TurnStart { turn: 1 },
            TurnEvent::StepStart { turn: 1, step: 1 },
            turn_message(Some(sample), None, "p", "m", 1),
            TurnEvent::StepEnd { turn: 1, step: 1 },
            TurnEvent::StepStart { turn: 1, step: 2 },
            turn_message(Some(sample), None, "p", "m", 2),
            TurnEvent::StepEnd { turn: 1, step: 2 },
            TurnEvent::TurnEnd { turn: 1 },
        ];
        assert_eq!(derive_turn_token_usage(&events), None);
    }

    #[test]
    fn surface_projection_shadow_price_protocol() {
        let append = SurfaceProjectionEvent::Surface {
            seq: 5,
            op: SurfaceOp::Append,
            message: Some(user("abcd")),
        };
        let fold = fold_surface_projection(None, &append).unwrap();
        assert_eq!(fold.delta_tokens, 9);
        assert_eq!(fold.claim, None);

        let armed = fold_surface_projection(
            None,
            &SurfaceProjectionEvent::Compaction {
                start: 0,
                end: 4,
                tokens: 40,
            },
        )
        .unwrap();
        assert_eq!(armed.delta_tokens, 0);
        let replace = SurfaceProjectionEvent::Surface {
            seq: 6,
            op: SurfaceOp::Replace {
                start_seq: 0,
                end_seq: 4,
            },
            message: Some(user("abcd")),
        };
        let fold = fold_surface_projection(armed.claim, &replace).unwrap();
        assert_eq!(fold.delta_tokens, -31);
        assert_eq!(fold.claim, None);

        // No claim: historical replacement folds neutrally. Wrong claim: loud.
        assert_eq!(
            fold_surface_projection(None, &replace).unwrap().delta_tokens,
            0
        );
        let wrong = ShadowPriceClaim {
            start: 1,
            end: 4,
            tokens: 40,
        };
        assert_eq!(
            fold_surface_projection(Some(wrong), &replace)
                .unwrap_err()
                .code,
            TokenMeterErrorCode::ClaimMismatch
        );
        // Any other event expires the claim.
        let expired =
            fold_surface_projection(armed.claim, &SurfaceProjectionEvent::NonSurface).unwrap();
        assert_eq!(expired.claim, None);
    }

    #[test]
    fn token_usage_projection_replaces_then_accumulates() {
        let mut state = TokenUsageState::init();
        assert_eq!(state.view(), TokenUsageProjection::default());
        let assistant = |sample: Option<RawTokenUsage>, finished: bool| TokenUsageEvent::Assistant {
            turn: 1,
            step: 1,
            sample,
            attempt_finished: finished,
        };
        assert!(state.apply(&assistant(Some(usage()), false)).unwrap());
        assert_eq!(state.view().uncached_input_tokens, 100);
        // Identical restated sample does not double count.
        assert!(!state.apply(&assistant(Some(usage()), false)).unwrap());
        assert_eq!(state.view().uncached_input_tokens, 100);
        // A newer same-step sample replaces the earlier one.
        let mut bigger = usage();
        bigger.input_tokens = 130.0;
        assert!(state.apply(&assistant(Some(bigger), false)).unwrap());
        assert_eq!(state.view().uncached_input_tokens, 130);
        // A finished attempt closes the slot; the next attempt adds.
        assert!(state.apply(&assistant(Some(bigger), true)).unwrap());
        assert!(state.apply(&assistant(Some(usage()), false)).unwrap());
        assert_eq!(state.view().uncached_input_tokens, 230);
        // Retry-started also closes the slot.
        assert!(state
            .apply(&TokenUsageEvent::RetryStarted { turn: 1, step: 1 })
            .unwrap());
        assert!(state.apply(&assistant(Some(usage()), false)).unwrap());
        assert_eq!(state.view().uncached_input_tokens, 330);
        assert!(!state.apply(&TokenUsageEvent::Other).unwrap());
        assert!(!state.apply(&assistant(None, true)).unwrap());

        // Invalid sample fails closed without mutating totals.
        let mut bad = usage();
        bad.output_tokens = f64::NAN;
        let before = state;
        assert_eq!(
            state.apply(&assistant(Some(bad), false)).unwrap_err().code,
            TokenMeterErrorCode::InvalidCount
        );
        assert_eq!(state, before);
    }

    fn pressure_event(
        surface: SurfaceProjectionEvent,
        context_window: Option<Option<f64>>,
        usage: Option<RawTokenUsage>,
    ) -> ContextPressureEvent {
        ContextPressureEvent {
            surface,
            context_window,
            usage,
        }
    }

    #[test]
    fn context_pressure_stamps_sample_before_surface_joins() {
        let mut state = ContextPressureState::init();
        assert_eq!(state.view(), ContextPressureProjection::default());
        // Assistant message: usage sampled against the pre-append surface.
        let event = pressure_event(
            SurfaceProjectionEvent::Surface {
                seq: 0,
                op: SurfaceOp::Append,
                message: Some(user("abcd")),
            },
            None,
            Some(usage()),
        );
        assert!(state.apply(&event).unwrap());
        assert_eq!(state.surface_tokens, 9);
        assert_eq!(state.sampled_surface_tokens, Some(0));
        let view = state.view();
        assert_eq!(view.pressure_tokens, Some(150));
        assert_eq!(view.projected_tokens, Some(159));
        assert_eq!(view.context_window, None);

        // Capacity is last-wins and removable.
        let record = |window: Option<f64>| {
            pressure_event(SurfaceProjectionEvent::NonSurface, Some(window), None)
        };
        assert!(state.apply(&record(Some(128_000.0))).unwrap());
        assert_eq!(state.view().context_window, Some(128_000));
        assert!(!state.apply(&record(Some(128_000.0))).unwrap());
        assert!(state.apply(&record(None)).unwrap());
        assert_eq!(state.view().context_window, None);
        for bad in [0.0, -1.0, 1.5, f64::NAN, f64::INFINITY] {
            assert!(state.apply(&record(Some(bad))).is_err(), "{bad}");
        }
    }

    #[test]
    fn context_pressure_compaction_shrinks_and_clamps() {
        let mut state = ContextPressureState::init();
        let big = user(&"x".repeat(368));
        state
            .apply(&pressure_event(
                SurfaceProjectionEvent::Surface {
                    seq: 0,
                    op: SurfaceOp::Append,
                    message: Some(big),
                },
                None,
                None,
            ))
            .unwrap();
        assert_eq!(state.surface_tokens, 100);
        let mut small_usage = usage();
        small_usage.input_tokens = 10.0;
        small_usage.cache_read_tokens = None;
        state
            .apply(&pressure_event(
                SurfaceProjectionEvent::NonSurface,
                None,
                Some(small_usage),
            ))
            .unwrap();
        assert_eq!(state.view().projected_tokens, Some(10));
        state
            .apply(&pressure_event(
                SurfaceProjectionEvent::Compaction {
                    start: 0,
                    end: 0,
                    tokens: 100,
                },
                None,
                None,
            ))
            .unwrap();
        state
            .apply(&pressure_event(
                SurfaceProjectionEvent::Surface {
                    seq: 1,
                    op: SurfaceOp::Replace {
                        start_seq: 0,
                        end_seq: 0,
                    },
                    message: None,
                },
                None,
                None,
            ))
            .unwrap();
        assert_eq!(state.surface_tokens, 0);
        // Heuristic error drove the projection below zero: clamped.
        assert_eq!(state.view().projected_tokens, Some(0));
    }

    #[test]
    fn breakdown_tracks_system_tools_and_messages() {
        let mut state = ContextBreakdownState::init();
        assert_eq!(state.view(), ContextBreakdownProjection::default());
        let surface = |seq: u64,
                       op: SurfaceOp,
                       message: Option<MeterMessage>,
                       is_system: bool| BreakdownEvent::Surface {
            seq,
            op,
            message,
            is_system,
        };
        let system = MeterMessage::text(MeterRole::System, "abcdefgh");
        assert!(state
            .apply(&surface(0, SurfaceOp::Append, Some(system), true))
            .unwrap());
        assert_eq!(state.view().system_tokens, 6);
        assert_eq!(state.view().message_tokens, 0);
        assert!(state
            .apply(&surface(1, SurfaceOp::Append, Some(user("abcd")), false))
            .unwrap());
        assert_eq!(state.view().message_tokens, 9);
        let tools = vec![JsonValue::object([(
            "name",
            JsonValue::String("read".to_string()),
        )])];
        assert!(state
            .apply(&BreakdownEvent::RequestHeader { tools: Some(tools) })
            .unwrap());
        assert_eq!(state.view().tools_tokens, 9);

        // Metered compaction removes the system node and shrinks messages.
        state
            .apply(&BreakdownEvent::Compaction {
                start: 0,
                end: 1,
                tokens: 15,
                shadowed_seqs: vec![0, 1],
            })
            .unwrap();
        state
            .apply(&surface(
                2,
                SurfaceOp::Replace {
                    start_seq: 0,
                    end_seq: 1,
                },
                Some(user("abcd")),
                false,
            ))
            .unwrap();
        assert!(state.systems.is_empty());
        assert_eq!(state.view().system_tokens, 0);
        assert_eq!(state.view().message_tokens, 9);
        assert_eq!(state.view().tools_tokens, 9);
    }

    #[test]
    fn breakdown_unmetered_rewrites_and_claim_errors() {
        let mut state = ContextBreakdownState::init();
        let system = |text: &str| MeterMessage::text(MeterRole::System, text);
        state
            .apply(&BreakdownEvent::Surface {
                seq: 0,
                op: SurfaceOp::Append,
                message: Some(system("abcdefgh")),
                is_system: true,
            })
            .unwrap();
        // Unmetered single-system rewrite reprices from bounded state.
        state
            .apply(&BreakdownEvent::Surface {
                seq: 1,
                op: SurfaceOp::Replace {
                    start_seq: 0,
                    end_seq: 0,
                },
                message: Some(system("abcd")),
                is_system: true,
            })
            .unwrap();
        assert_eq!(state.view().system_tokens, 5);
        assert_eq!(state.systems[0].seq, 1);
        // Unmetered non-system replacement folds at zero delta.
        let before = state.clone();
        state
            .apply(&BreakdownEvent::Surface {
                seq: 2,
                op: SurfaceOp::Replace {
                    start_seq: 40,
                    end_seq: 50,
                },
                message: Some(user("abcd")),
                is_system: false,
            })
            .unwrap();
        assert_eq!(state, before);

        // Contradicting claim and claimed system replacement fail loud,
        // leaving prior state intact.
        state
            .apply(&BreakdownEvent::Compaction {
                start: 1,
                end: 1,
                tokens: 5,
                shadowed_seqs: vec![1],
            })
            .unwrap();
        let armed = state.clone();
        assert!(state
            .apply(&BreakdownEvent::Surface {
                seq: 3,
                op: SurfaceOp::Replace {
                    start_seq: 1,
                    end_seq: 2,
                },
                message: Some(user("abcd")),
                is_system: false,
            })
            .is_err());
        assert_eq!(state, armed);
        assert!(state
            .apply(&BreakdownEvent::Surface {
                seq: 3,
                op: SurfaceOp::Replace {
                    start_seq: 1,
                    end_seq: 1,
                },
                message: Some(system("abcd")),
                is_system: true,
            })
            .is_err());
        assert_eq!(state, armed);
        // The claim expires at the next unrelated event.
        assert!(state.apply(&BreakdownEvent::Other).unwrap());
        assert_eq!(state.claim, None);
    }

    #[test]
    fn measurement_anchor_requires_header_and_step_boundary() {
        let mut state = MeasurementState::init();
        let assistant = |usage: Option<RawTokenUsage>| MeasurementEvent::AssistantMessage {
            seq: 3,
            turn: 1,
            step: 1,
            usage,
            stream_blocks: vec![text_block("abcd")],
            message: Some(user("abcdefgh")),
        };
        // No open step: rejected and latched by the projection wrapper.
        assert!(advance_measurement(&state, &assistant(Some(usage()))).is_err());
        assert!(apply_measurement(&mut state, &assistant(Some(usage()))).unwrap());
        assert_eq!(state.invalid_seq, Some(3));
        assert!(!apply_measurement(&mut state, &MeasurementEvent::Other { seq: 4 }).unwrap());

        // Usage anchors only under a recorded header.
        let mut state = MeasurementState::init();
        state = advance_measurement(
            &state,
            &MeasurementEvent::StepStart {
                seq: 1,
                turn: 1,
                step: 1,
            },
        )
        .unwrap();
        let no_header = advance_measurement(&state, &assistant(Some(usage()))).unwrap();
        let anchor = no_header.anchor.unwrap();
        assert_eq!(anchor.usage, None);
        assert_eq!(anchor.assistant_tokens, 10);
        assert_eq!(anchor.header_seq, None);

        let mut state = MeasurementState::init();
        state = advance_measurement(&state, &MeasurementEvent::RequestHeader { seq: 0 }).unwrap();
        state = advance_measurement(
            &state,
            &MeasurementEvent::StepStart {
                seq: 1,
                turn: 1,
                step: 1,
            },
        )
        .unwrap();
        // Overlapping step/start is invalid.
        assert!(advance_measurement(
            &state,
            &MeasurementEvent::StepStart {
                seq: 2,
                turn: 1,
                step: 2,
            },
        )
        .is_err());
        state = advance_measurement(&state, &assistant(Some(usage()))).unwrap();
        let anchor = state.anchor.unwrap();
        assert_eq!(anchor.usage, Some(usage()));
        assert_eq!(anchor.assistant_tokens, 9);
        assert_eq!(anchor.header_seq, Some(0));
        state = advance_measurement(
            &state,
            &MeasurementEvent::StepEnd {
                seq: 4,
                turn: 1,
                step: 1,
            },
        )
        .unwrap();
        assert_eq!(state.step_start, None);
    }

    #[test]
    fn measure_baseline_selects_none_estimated_and_usage() {
        let empty = PricedSurface {
            nodes: vec![],
            surface_tokens: 0,
        };
        let measured = measure_baseline(0, &empty, 0, false, false, None, None).unwrap();
        assert_eq!(measured.baseline, TokenMeasurementBaseline::None);
        assert_eq!(measured.total_tokens, 0);
        assert_eq!(measured.baseline.kind(), "none");

        let priced = PricedSurface {
            nodes: vec![TokenSurfaceNode {
                seq: 0,
                tokens: 41,
                heuristic_tokens: 41,
            }],
            surface_tokens: 41,
        };
        let measured = measure_baseline(1, &priced, 9, true, false, None, None).unwrap();
        assert_eq!(
            measured.baseline,
            TokenMeasurementBaseline::Estimated { tokens: 50 }
        );
        assert_eq!(measured.surface_delta_tokens, 0);
        assert_eq!(measured.total_tokens, 50);

        // Matching anchor: provider usage wins only at or above the
        // full heuristic anchor (tools 9 + anchor surface 41 + assistant 9).
        let anchor = AnchorFacts {
            assistant_tokens: 9,
            usage: Some(usage()),
        };
        let measured =
            measure_baseline(2, &priced, 9, true, true, Some(&anchor), Some(41)).unwrap();
        assert_eq!(measured.baseline.kind(), "usage");
        assert_eq!(measured.baseline.tokens(), 170);
        assert_eq!(measured.surface_delta_tokens, 0);
        assert_eq!(measured.total_tokens, 170);

        let mut weak = usage();
        weak.input_tokens = 1.0;
        weak.output_tokens = 1.0;
        weak.cache_read_tokens = None;
        let weak_anchor = AnchorFacts {
            assistant_tokens: 9,
            usage: Some(weak),
        };
        let measured =
            measure_baseline(2, &priced, 9, true, true, Some(&weak_anchor), Some(41)).unwrap();
        assert_eq!(
            measured.baseline,
            TokenMeasurementBaseline::Estimated { tokens: 59 }
        );

        // Signed delta can shrink pressure, clamped at zero total.
        let shrunk = measure_baseline(
            3,
            &empty,
            0,
            true,
            true,
            Some(&AnchorFacts {
                assistant_tokens: 0,
                usage: None,
            }),
            Some(100),
        )
        .unwrap();
        assert_eq!(shrunk.surface_delta_tokens, -100);
        assert_eq!(shrunk.total_tokens, 0);

        // Inconsistent surface and missing anchor repricing fail closed.
        let inconsistent = PricedSurface {
            nodes: priced.nodes.clone(),
            surface_tokens: 40,
        };
        assert_eq!(
            measure_baseline(1, &inconsistent, 0, true, false, None, None)
                .unwrap_err()
                .code,
            TokenMeterErrorCode::InconsistentSurface
        );
        assert!(measure_baseline(2, &priced, 9, true, true, Some(&anchor), None).is_err());
    }

    #[test]
    fn debug_redacts_message_and_route_text() {
        let message = user("top secret prompt");
        assert!(!format!("{message:?}").contains("secret"));
        assert!(!format!("{:?}", text_block("top secret")).contains("secret"));
        let price = ImageRequestPrice {
            visual_tokens: 1.0,
            text: "secret handle".to_string(),
        };
        assert!(!format!("{price:?}").contains("secret"));
        let event = turn_message(Some(usage()), None, "secret-provider", "secret-model", 1);
        assert!(!format!("{event:?}").contains("secret"));
    }
}
