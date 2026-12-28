//! `harness-guard` — pure-std repeat-tool-call reminder detector and
//! cooperative tool timeout policy.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/guard/repeat-tool-reminder/src/index.ts:1-245`
//!     (`Config`, `validateThresholds`, `canonicalize`, `wildcardToRegExp`,
//!     `previewArguments`, chain `observe`, user-interjection reset)
//!   - `upstream/dsh/packages/guard/timeout-policy/src/index.ts:1-81`
//!     (`TOOL_TIMEOUT`, `toolTimeoutResult`, deadline wrapper semantics)
//! - **Blood discipline** (`blood 0.0.23`): AGENTS.md §4 invariants #1
//!   (reminders are logged model context, never silent vetoes), #2
//!   (`declared_caps = []` — guards observe/enrich, they hold no host caps),
//!   #4 (deadline is an explicit armed value consumed by evaluation);
//!   `upstream/blood-guide/ownership.txt:42-48`, `effects.txt:5-23`,
//!   `packages.txt:15-30`.
//! - **Deferred** (recorded in `docs/tasks/M2-batch13.yaml`): live wiring —
//!   Cordis `tools/post-execute` / `tools/execute` listeners, signal swap,
//!   and the `@deepseek-ai/dsh-timeout` timer. This crate is the pure logic
//!   those seams will call, with injected counts/clocks.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use harness_caps::Cap;
pub use harness_types::json_escape;
use harness_core::tools::{ToolErrorInfo, ToolFailure};

/// Guards hold no host capabilities (Invariant #2): they observe and enrich
/// decisions; execution caps stay with the tools themselves.
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Structured guard error (AGENTS.md §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardError {
    pub code: &'static str,
    pub expected: String,
    pub found: String,
    pub location: &'static str,
    pub fix_hint: &'static str,
}
impl GuardError {
    fn new(expected: impl Into<String>, found: impl Into<String>, fix_hint: &'static str) -> Self {
        Self {
            code: "GUARD_INVALID_CONFIG",
            expected: expected.into(),
            found: found.into(),
            location: "harness-guard (upstream: packages/guard/repeat-tool-reminder/src/index.ts)",
            fix_hint,
        }
    }
}
impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}: expected {}, found {} at {} ({})",
            self.code, self.expected, self.found, self.location, self.fix_hint
        )
    }
}
impl std::error::Error for GuardError {}

// ---------------------------------------------------------------------------
// repeat-tool-reminder (index.ts:35-245)
// ---------------------------------------------------------------------------

/// Repeat-reminder configuration (`index.ts:35-67`). Patterns are
/// `*`-wildcard predicates over tool names at call time, not registry
/// references — a pattern matching nothing is valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatConfig {
    /// Consecutive-repeat counts that trigger a reminder (default `[3,5,8]`).
    pub thresholds: Vec<i64>,
    /// Tool-name patterns to track; empty means every tool is tracked.
    pub include: Vec<String>,
    /// Tool-name patterns transparent to the chain (neither count nor reset).
    pub exclude: Vec<String>,
    /// Patterns whose successful calls end the chain without counting.
    /// Matched before include/exclude; a failed call counts normally.
    pub restart_count_after: Vec<String>,
    /// Max chars of canonical arguments quoted in the detailed reminder.
    pub arguments_preview_chars: i64,
}
impl Default for RepeatConfig {
    fn default() -> Self {
        Self {
            thresholds: vec![3, 5, 8],
            include: Vec::new(),
            exclude: Vec::new(),
            restart_count_after: Vec::new(),
            arguments_preview_chars: 500,
        }
    }
}

/// Validated, normalized config (thresholds sorted ascending).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedRepeatConfig {
    pub thresholds: Vec<u64>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub restart_count_after: Vec<String>,
    pub arguments_preview_chars: usize,
}

/// Fail-loud threshold validation (`index.ts:143-158`): non-empty, every
/// value an integer >= 2, no duplicates; returns sorted ascending.
pub fn validate_thresholds(values: &[i64]) -> Result<Vec<u64>, GuardError> {
    if values.is_empty() {
        return Err(GuardError::new(
            "non-empty thresholds",
            "repeat-tool-reminder: `thresholds` must not be empty",
            "supply at least one threshold >= 2",
        ));
    }
    for value in values {
        if *value < 2 {
            return Err(GuardError::new(
                "every threshold an integer >= 2",
                format!(
                    "repeat-tool-reminder: invalid threshold {value} — every threshold must be an integer >= 2"
                ),
                "raise the threshold to at least 2",
            ));
        }
    }
    let unique: BTreeSet<i64> = values.iter().copied().collect();
    if unique.len() != values.len() {
        return Err(GuardError::new(
            "unique thresholds",
            "repeat-tool-reminder: `thresholds` must not contain duplicates",
            "remove duplicate thresholds",
        ));
    }
    let mut sorted: Vec<u64> = values.iter().map(|v| *v as u64).collect();
    sorted.sort_unstable();
    Ok(sorted)
}

impl RepeatConfig {
    /// Validate + normalize (`index.ts:177-189` load-time checks).
    pub fn resolve(&self) -> Result<ResolvedRepeatConfig, GuardError> {
        let thresholds = validate_thresholds(&self.thresholds)?;
        if self.arguments_preview_chars < 1 {
            return Err(GuardError::new(
                "argumentsPreviewChars an integer >= 1",
                format!(
                    "repeat-tool-reminder: invalid argumentsPreviewChars {} — must be an integer >= 1",
                    self.arguments_preview_chars
                ),
                "set arguments_preview_chars to at least 1",
            ));
        }
        Ok(ResolvedRepeatConfig {
            thresholds,
            include: self.include.clone(),
            exclude: self.exclude.clone(),
            restart_count_after: self.restart_count_after.clone(),
            arguments_preview_chars: self.arguments_preview_chars as usize,
        })
    }
}

/// Anchored `*`-wildcard match (`index.ts:123-126`): every other character
/// matches literally (regex metacharacters included).
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let v: Vec<char> = value.chars().collect();
    // Classic two-pointer glob match with star backtracking.
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star, mut star_vi) = (usize::MAX, 0usize);
    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = pi;
            star_vi = vi;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn any_match(patterns: &[String], value: &str) -> bool {
    patterns.iter().any(|p| wildcard_match(p, value))
}

/// Gentle first-threshold reminder (`index.ts:78-82`), keyed to
/// `thresholds[0]`, not a literal count.
pub const GENTLE_REMINDER: &str = "You are repeating the exact same tool call with identical arguments. Carefully analyze the previous result before calling again: if the task is not complete, try a different approach or different arguments instead of repeating the call.";

/// Detailed later-threshold reminder (`index.ts:85-93`).
pub fn detailed_reminder(tool_name: &str, count: u64, canonical_arguments: &str) -> String {
    format!(
        "Repeated tool call detected:\n- tool: {tool_name}\n- consecutive_calls: {count}\n- arguments: {canonical_arguments}\nThe repeated calls are not making progress. Do not call this tool with these exact arguments again. Inspect the latest result and choose a different action, different arguments, or finish the task if enough evidence has been gathered."
    )
}

/// Head-truncate canonical arguments for quoting (`index.ts:133-136`).
/// Bounds only model-visible text; detection always uses the full string.
/// Counts Unicode scalars (upstream UTF-16 code units; known_differences).
pub fn preview_arguments(canonical: &str, cap: usize) -> String {
    let total = canonical.chars().count();
    if total <= cap {
        return canonical.to_owned();
    }
    let head: String = canonical.chars().take(cap).collect();
    format!("{head}… (+{} more chars)", total - cap)
}

// --- JSON canonicalization (index.ts:104-120) ------------------------------

/// Minimal JSON value for canonicalization. Numbers keep their raw token;
/// stringification normalizes them like `JSON.stringify` for common forms.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

/// Maximum JSON nesting depth (batch13 B1): deeper input returns `None`
/// and takes the raw-string fallback instead of overflowing the stack.
pub const MAX_JSON_DEPTH: usize = 128;

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}
impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }
    fn value(&mut self) -> Option<JsonValue> {
        if self.depth > MAX_JSON_DEPTH {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut entries = Vec::new();
                self.ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(JsonValue::Object(entries));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    self.ws();
                    if self.peek() != Some(b':') {
                        return None;
                    }
                    self.pos += 1;
                    self.depth += 1;
                    let value = self.value();
                    self.depth -= 1;
                    let value = value?;
                    entries.push((key, value));
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(JsonValue::Object(entries));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(JsonValue::Array(items));
                }
                loop {
                    self.depth += 1;
                    let item = self.value();
                    self.depth -= 1;
                    items.push(item?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(JsonValue::Array(items));
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string().map(JsonValue::String),
            b't' => self.literal("true").map(|()| JsonValue::Bool(true)),
            b'f' => self.literal("false").map(|()| JsonValue::Bool(false)),
            b'n' => self.literal("null").map(|()| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }
    fn literal(&mut self, lit: &str) -> Option<()> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Some(())
        } else {
            None
        }
    }
    fn number(&mut self) -> Option<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Some(JsonValue::Number(
            std::str::from_utf8(&self.bytes[start..self.pos]).ok()?.to_owned(),
        ))
    }
    fn string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let byte = self.peek()?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek()?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                // Surrogate pair.
                                if self.peek() == Some(b'\\') {
                                    self.pos += 1;
                                    if self.peek() == Some(b'u') {
                                        self.pos += 1;
                                        let lo = self.hex4()?;
                                        if (0xDC00..0xE000).contains(&lo) {
                                            let cp = 0x10000
                                                + (((hi - 0xD800) as u32) << 10)
                                                + (lo - 0xDC00) as u32;
                                            out.push(char::from_u32(cp)?);
                                            continue;
                                        }
                                    }
                                }
                                return None;
                            }
                            out.push(char::from_u32(hi as u32)?);
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                _ => {
                    // Copy one UTF-8 scalar.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                    let ch = rest.chars().next()?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
    }
    fn hex4(&mut self) -> Option<u16> {
        let text = std::str::from_utf8(self.bytes.get(self.pos..self.pos + 4)?).ok()?;
        let value = u16::from_str_radix(text, 16).ok()?;
        self.pos += 4;
        Some(value)
    }
}

/// Parse a JSON document; `None` on malformed input (the upstream raw-string
/// fallback case, `index.ts:96-102`).
pub fn parse_json(raw: &str) -> Option<JsonValue> {
    let mut parser = JsonParser { bytes: raw.as_bytes(), pos: 0, depth: 0 };
    let value = parser.value()?;
    parser.ws();
    if parser.pos == raw.len() {
        Some(value)
    } else {
        None
    }
}

/// Deep key-sort (`index.ts:104-115`): objects sorted by key recursively,
/// arrays keep order. Duplicate keys: last wins, as in `JSON.parse`.
pub fn sort_json_value(value: &JsonValue) -> JsonValue {
    match value {
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(sort_json_value).collect())
        }
        JsonValue::Object(entries) => {
            let mut map: BTreeMap<String, JsonValue> = BTreeMap::new();
            for (key, val) in entries {
                map.insert(key.clone(), sort_json_value(val));
            }
            JsonValue::Object(map.into_iter().collect())
        }
        other => other.clone(),
    }
}

fn normalize_number(raw: &str) -> String {
    // JSON.stringify parity for common forms: 1.0 -> 1, 1e2 -> 100, -0 -> 0.
    if let Ok(int) = raw.parse::<i64>() {
        return int.to_string();
    }
    if let Ok(float) = raw.parse::<f64>() {
        if !float.is_finite() {
            // JSON.stringify(Infinity) === "null" (batch13 A2).
            return "null".to_owned();
        }
        if float == 0.0 {
            return "0".to_owned();
        }
        if float.fract() == 0.0 && float.abs() < 9_007_199_254_740_992.0 {
            return format!("{}", float as i64);
        }
        return format!("{float}");
    }
    raw.to_owned()
}

/// `JSON.stringify` of a value (compact, RFC 8259 escapes).
pub fn stringify_json(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "null".to_owned(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Number(raw) => normalize_number(raw),
        JsonValue::String(s) => json_escape(s),
        JsonValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(stringify_json).collect();
            format!("[{}]", parts.join(","))
        }
        JsonValue::Object(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}:{}", json_escape(k), stringify_json(v)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Canonical argument string (`index.ts:118-120`): deep key-sort, then
/// stringify. Malformed argument JSON falls back to the raw string value,
/// exactly as upstream's `JSON.parse` fallback (`index.ts:96-102`).
pub fn canonicalize_arguments(raw: &str) -> String {
    match parse_json(raw) {
        Some(value) => stringify_json(&sort_json_value(&value)),
        None => json_escape(raw),
    }
}

/// One emitted reminder (`index.ts:219-224`): model-visible text plus the
/// `{kind:'repeat-tool-reminder'}` source summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatReminder {
    pub text: String,
    pub summary: String,
    pub tool_name: String,
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Chain {
    key: String,
    count: u64,
}

/// Per-agent consecutive-repeat detector (`index.ts:167-245`). Advisory
/// only: it enriches post-execute decisions, never vetoes or rewrites.
/// Agent identity is an opaque key supplied by the host (upstream WeakMap).
#[derive(Debug, Clone)]
pub struct RepeatGuard {
    config: ResolvedRepeatConfig,
    threshold_set: BTreeSet<u64>,
    chains: BTreeMap<String, Chain>,
}

impl RepeatGuard {
    pub fn new(config: RepeatConfig) -> Result<Self, GuardError> {
        let resolved = config.resolve()?;
        let threshold_set = resolved.thresholds.iter().copied().collect();
        Ok(Self {
            config: resolved,
            threshold_set,
            chains: BTreeMap::new(),
        })
    }
    pub fn config(&self) -> &ResolvedRepeatConfig {
        &self.config
    }
    /// Whether a tool participates in the chain (`index.ts:192-195`):
    /// untracked calls are transparent (neither count nor reset).
    pub fn tracked(&self, tool_name: &str) -> bool {
        if !self.config.include.is_empty() && !any_match(&self.config.include, tool_name) {
            return false;
        }
        !any_match(&self.config.exclude, tool_name)
    }
    /// Current chain count for an agent (0 when no chain).
    pub fn chain_count(&self, agent_key: &str) -> u64 {
        self.chains.get(agent_key).map(|c| c.count).unwrap_or(0)
    }
    /// User interjection resets the chain (`index.ts:238-242`).
    pub fn on_user_message(&mut self, agent_key: &str) {
        self.chains.remove(agent_key);
    }

    /// Advance one agent's chain for a model-direct attempt and return the
    /// reminder at a configured threshold (`index.ts:205-225`). Nested
    /// executions and non-agent calls neither count nor reset. Denied calls
    /// count (they flow through post-execute upstream).
    pub fn observe(
        &mut self,
        agent_key: Option<&str>,
        is_nested: bool,
        tool_name: &str,
        raw_arguments: &str,
        is_error: bool,
    ) -> Option<RepeatReminder> {
        let agent_key = agent_key?;
        if is_nested {
            return None;
        }
        if !is_error && any_match(&self.config.restart_count_after, tool_name) {
            self.chains.remove(agent_key);
            return None;
        }
        if !self.tracked(tool_name) {
            return None;
        }
        let canonical = canonicalize_arguments(raw_arguments);
        let key = stringify_json(&JsonValue::Array(vec![
            JsonValue::String(tool_name.to_owned()),
            JsonValue::String(canonical.clone()),
        ]));
        let count = match self.chains.get(agent_key) {
            Some(chain) if chain.key == key => chain.count + 1,
            _ => 1,
        };
        self.chains.insert(agent_key.to_owned(), Chain { key, count });
        if !self.threshold_set.contains(&count) {
            return None;
        }
        let text = if count == self.config.thresholds[0] {
            GENTLE_REMINDER.to_owned()
        } else {
            detailed_reminder(
                tool_name,
                count,
                &preview_arguments(&canonical, self.config.arguments_preview_chars),
            )
        };
        Some(RepeatReminder {
            text,
            summary: format!("{tool_name} × {count}"),
            tool_name: tool_name.to_owned(),
            count,
        })
    }
}

// ---------------------------------------------------------------------------
// timeout-policy (timeout-policy/src/index.ts:1-81)
// ---------------------------------------------------------------------------

/// Code owned by the timeout plugin, used both as the internal deadline
/// classification and the structured error code (`index.ts:25`).
pub const TOOL_TIMEOUT: &str = "TOOL_TIMEOUT";

/// Structured result substituted when the plugin's deadline wins
/// (`index.ts:41-48`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolTimeoutResult {
    pub content: String,
    pub is_error: bool,
    pub error_message: String,
    pub error_name: &'static str,
    pub error_code: &'static str,
}

/// Build the `TOOL_TIMEOUT` replacement result for an elapsed budget.
pub fn tool_timeout_result(timeout_ms: u64) -> ToolTimeoutResult {
    let message = format!("tool call timed out after {timeout_ms}ms");
    ToolTimeoutResult {
        content: format!("Error: {message}"),
        is_error: true,
        error_message: message,
        error_name: "ToolTimeoutError",
        error_code: TOOL_TIMEOUT,
    }
}

impl ToolTimeoutResult {
    /// As a harness-core [`ToolFailure`] with structured [`ToolErrorInfo`].
    pub fn to_tool_failure(&self) -> ToolFailure {
        ToolFailure::with_info(
            self.error_message.clone(),
            ToolErrorInfo::new(self.error_name, self.error_code),
        )
    }
}

/// An armed cooperative deadline (injected clock; no timer thread).
/// The tool promises to honor the abort signal; expiry is evaluated, never
/// raced against the tool (`index.ts:1-6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArmedDeadline {
    pub timeout_ms: u64,
    pub deadline_ms: u64,
}
impl ArmedDeadline {
    /// Arm at `now_ms`; `None` on deadline overflow (fail-closed: caller
    /// must not run unbounded — treat as immediately expired upstream).
    pub fn arm(now_ms: u64, timeout_ms: u64) -> Option<Self> {
        now_ms.checked_add(timeout_ms).map(|deadline_ms| Self {
            timeout_ms,
            deadline_ms,
        })
    }
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.deadline_ms
    }
    pub fn remaining_ms(&self, now_ms: u64) -> u64 {
        self.deadline_ms.saturating_sub(now_ms)
    }
}

/// What the timeout wrapper does with a completed call (`index.ts:55-81`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TimeoutDecision {
    /// Tool declared no budget: delegate unchanged.
    DelegateUnchanged,
    /// Budget declared, own timer did not fire: pass the result through.
    /// (An outer/nested deadline firing reads as ordinary upstream cancel.)
    PassThrough,
    /// Own timer fired: replace whatever the tool returned.
    ReplaceWithTimeout(ToolTimeoutResult),
}

/// Evaluate a completed call against the policy. `own_timer_fired` is scoped
/// to this plugin's `TOOL_TIMEOUT` classification (`index.ts:18-24,73`): a
/// nested outer deadline must pass `false` here.
pub fn evaluate_timeout(
    timeout_ms: Option<u64>,
    own_timer_fired: bool,
) -> TimeoutDecision {
    match timeout_ms {
        None => TimeoutDecision::DelegateUnchanged,
        Some(_) if !own_timer_fired => TimeoutDecision::PassThrough,
        Some(ms) => TimeoutDecision::ReplaceWithTimeout(tool_timeout_result(ms)),
    }
}

/// Injected-clock convenience: arm + evaluate in one pure step.
pub fn evaluate_timeout_at(
    timeout_ms: Option<u64>,
    started_ms: u64,
    now_ms: u64,
) -> TimeoutDecision {
    let Some(ms) = timeout_ms else {
        return TimeoutDecision::DelegateUnchanged;
    };
    // Overflow arming fails closed as expired.
    let fired = ArmedDeadline::arm(started_ms, ms)
        .map(|d| d.is_expired(now_ms))
        .unwrap_or(true);
    evaluate_timeout(Some(ms), fired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thresholds_fail_loud_and_normalize() {
        assert_eq!(validate_thresholds(&[8, 3, 5]).unwrap(), vec![3, 5, 8]);
        assert!(validate_thresholds(&[]).is_err());
        assert!(validate_thresholds(&[1]).is_err());
        assert!(validate_thresholds(&[3, 3]).is_err());
        let mut cfg = RepeatConfig::default();
        cfg.arguments_preview_chars = 0;
        assert!(cfg.resolve().is_err());
        assert!(RepeatGuard::new(RepeatConfig::default()).is_ok());
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn wildcard_patterns_are_anchored_and_literal_elsewhere() {
        assert!(wildcard_match("mcp_*", "mcp_read"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("a*c", "abbbc"));
        assert!(!wildcard_match("a*c", "abbbd"));
        assert!(!wildcard_match("read", "read_file"));
        // Regex metacharacters match literally.
        assert!(wildcard_match("a.b", "a.b"));
        assert!(!wildcard_match("a.b", "axb"));
        assert!(wildcard_match("tool+*", "tool+extra"));
    }

    #[test]
    fn canonicalize_sorts_keys_and_falls_back_on_malformed() {
        assert_eq!(
            canonicalize_arguments(r#"{"b":1,"a":{"d":[3,{"y":2,"x":1}],"c":true}}"#),
            r#"{"a":{"c":true,"d":[3,{"x":1,"y":2}]},"b":1}"#
        );
        // Property order does not change identity.
        assert_eq!(
            canonicalize_arguments(r#"{"a":1,"b":2}"#),
            canonicalize_arguments(r#"{"b":2,"a":1}"#)
        );
        assert_eq!(canonicalize_arguments("[1.0,1e2,-0]"), "[1,100,0]");
        assert_eq!(canonicalize_arguments(r#""hi\n""#), r#""hi\n""#);
        // Malformed JSON: raw-string fallback, quoted.
        assert_eq!(canonicalize_arguments("{oops"), r#""{oops""#);
        assert_eq!(preview_arguments("abcdef", 3), "abc… (+3 more chars)");
        assert_eq!(preview_arguments("abc", 3), "abc");
    }

    #[test]
    fn repeat_chain_thresholds_gentle_then_detailed() {
        let mut guard = RepeatGuard::new(RepeatConfig::default()).unwrap();
        let args = r#"{"path":"/tmp/x"}"#;
        assert!(guard.observe(Some("a1"), false, "read", args, false).is_none());
        assert!(guard.observe(Some("a1"), false, "read", args, false).is_none());
        let gentle = guard.observe(Some("a1"), false, "read", args, false).unwrap();
        assert_eq!(gentle.count, 3);
        assert_eq!(gentle.text, GENTLE_REMINDER);
        assert_eq!(gentle.summary, "read × 3");
        assert!(guard.observe(Some("a1"), false, "read", args, false).is_none(), "4 not a threshold");
        let detailed = guard.observe(Some("a1"), false, "read", args, false).unwrap();
        assert_eq!(detailed.count, 5);
        assert!(detailed.text.contains("- tool: read"));
        assert!(detailed.text.contains("- consecutive_calls: 5"));
        assert!(detailed.text.contains(r#"- arguments: {"path":"/tmp/x"}"#));
        // Different arguments reset the run.
        assert!(guard.observe(Some("a1"), false, "read", r#"{"path":"/tmp/y"}"#, false).is_none());
        assert_eq!(guard.chain_count("a1"), 1);
        // Per-agent isolation.
        assert_eq!(guard.chain_count("a2"), 0);
        // User interjection resets.
        guard.on_user_message("a1");
        assert_eq!(guard.chain_count("a1"), 0);
    }

    #[test]
    fn repeat_transparency_restart_nested_and_denied() {
        let cfg = RepeatConfig {
            thresholds: vec![2],
            include: vec!["read*".to_owned()],
            exclude: vec!["read_secret".to_owned()],
            restart_count_after: vec!["wait_*".to_owned()],
            arguments_preview_chars: 10,
        };
        let mut guard = RepeatGuard::new(cfg).unwrap();
        // Untracked (not included) is transparent: neither counts nor resets.
        guard.observe(Some("a"), false, "read_file", "{}", false);
        guard.observe(Some("a"), false, "write_file", "{}", false);
        let hit = guard.observe(Some("a"), false, "read_file", "{}", false).unwrap();
        assert_eq!(hit.count, 2);
        // Excluded is transparent too.
        guard.observe(Some("a"), false, "read_secret", "{}", false);
        assert_eq!(guard.chain_count("a"), 2);
        // Successful restart tool ends the chain without counting.
        assert!(guard.observe(Some("a"), false, "wait_job", "{}", false).is_none());
        assert_eq!(guard.chain_count("a"), 0);
        // Failed restart tool counts like any other call (but wait_job is not
        // included here, so it stays transparent; use included restart name).
        let cfg2 = RepeatConfig {
            thresholds: vec![2],
            restart_count_after: vec!["read_file".to_owned()],
            ..RepeatConfig::default()
        };
        let mut guard2 = RepeatGuard::new(cfg2).unwrap();
        guard2.observe(Some("a"), false, "read_file", "{}", true); // failed: counts
        let hit = guard2.observe(Some("a"), false, "read_file", "{}", true).unwrap();
        assert_eq!(hit.count, 2, "denied/failed calls count");
        guard2.observe(Some("a"), false, "read_file", "{}", false); // success: restart
        assert_eq!(guard2.chain_count("a"), 0);
        // Nested and non-agent calls neither count nor reset.
        guard2.observe(Some("a"), false, "bash", "{}", false);
        assert!(guard2.observe(Some("a"), true, "bash", "{}", false).is_none());
        assert!(guard2.observe(None, false, "bash", "{}", false).is_none());
        assert_eq!(guard2.chain_count("a"), 1);
    }

    #[test]
    fn detailed_reminder_previews_truncated_arguments() {
        let cfg = RepeatConfig {
            thresholds: vec![2, 3],
            arguments_preview_chars: 5,
            ..RepeatConfig::default()
        };
        let mut guard = RepeatGuard::new(cfg).unwrap();
        let args = r#"{"command":"a very long command here"}"#;
        guard.observe(Some("a"), false, "bash", args, false);
        let gentle = guard.observe(Some("a"), false, "bash", args, false).unwrap();
        assert_eq!(gentle.text, GENTLE_REMINDER, "first threshold stays gentle");
        let detailed = guard.observe(Some("a"), false, "bash", args, false).unwrap();
        assert!(detailed.text.contains("more chars)"), "{}", detailed.text);
        // Detection still uses the full canonical string.
        assert!(guard.observe(Some("a"), false, "bash", r#"{"command":"other"}"#, false).is_none());
        assert_eq!(guard.chain_count("a"), 1);
    }

    #[test]
    fn timeout_policy_decisions_and_result_shape() {
        assert_eq!(evaluate_timeout(None, true), TimeoutDecision::DelegateUnchanged);
        assert_eq!(evaluate_timeout(Some(100), false), TimeoutDecision::PassThrough);
        let decision = evaluate_timeout(Some(250), true);
        let TimeoutDecision::ReplaceWithTimeout(result) = decision else {
            panic!("expected replacement");
        };
        assert_eq!(result.content, "Error: tool call timed out after 250ms");
        assert!(result.is_error);
        assert_eq!(result.error_name, "ToolTimeoutError");
        assert_eq!(result.error_code, TOOL_TIMEOUT);
        let failure = result.to_tool_failure();
        assert_eq!(failure.info.as_ref().unwrap().code, "TOOL_TIMEOUT");

        // Injected clock: before deadline passes, at deadline replaces.
        assert_eq!(evaluate_timeout_at(Some(100), 1_000, 1_099), TimeoutDecision::PassThrough);
        assert!(matches!(
            evaluate_timeout_at(Some(100), 1_000, 1_100),
            TimeoutDecision::ReplaceWithTimeout(_)
        ));
        assert_eq!(evaluate_timeout_at(None, 0, u64::MAX), TimeoutDecision::DelegateUnchanged);
        // Deadline arithmetic.
        let deadline = ArmedDeadline::arm(1_000, 100).unwrap();
        assert_eq!(deadline.remaining_ms(1_040), 60);
        assert!(!deadline.is_expired(1_099));
        assert!(deadline.is_expired(1_100));
        assert!(ArmedDeadline::arm(u64::MAX, 1).is_none());
        assert!(matches!(
            evaluate_timeout_at(Some(1), u64::MAX, 0),
            TimeoutDecision::ReplaceWithTimeout(_)
        ), "overflow arming fails closed");
    }

    #[test]
    fn deep_nesting_falls_back_without_stack_overflow() {
        // B1: 10k-deep nesting must return None (raw fallback), not crash.
        let deep = "[".repeat(10_000) + &"]".repeat(10_000);
        assert_eq!(parse_json(&deep), None);
        assert_eq!(canonicalize_arguments(&deep), json_escape(&deep));
        // Within the cap still parses.
        let ok = "[".repeat(64) + "1" + &"]".repeat(64);
        assert!(parse_json(&ok).is_some());
        // A2: overflowing exponent stringifies as null, never inf.
        assert_eq!(canonicalize_arguments("1e309"), "null");
        assert_eq!(canonicalize_arguments("-1e309"), "null");
    }
}
