//! `harness-system-prompt` — Pure-`std` DeepSeek system-prompt pure logic:
//! centrally allocated section/context orders, strict `{{variable}}`
//! interpolation, prompt/context rendering, canonical sorting, tool-order
//! application, section admission deltas, and the committed-sections
//! projection fold.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:52-172`
//!     (`AssembleContext`, `PromptSection`, `PromptContext`,
//!     `AssembledSection`, `AssembledContext`, `PromptPresentation`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:192-261`
//!     (`SECTION_ORDERS`, `CONTEXT_ORDERS`, persona section names,
//!     variable-name/group patterns, `TOOL_ORDER_REST`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:268-315`
//!     (`validateToolOrder`, `orderTools`, code-unit name comparison,
//!     section/tool ordering)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:365-453`
//!     (`renderPrompt`, `renderContextSnapshot`, `joinContextSections`,
//!     `renderContextSections`, strict interpolation)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:505-551`
//!     (config defaults; harness-identity / persona prefix / suffix sections)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:581-618`
//!     (section registration validation, `getSectionOrder`/`getContextOrder`)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:626-683`
//!     (context/variable registration validation)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:811-865`
//!     (single-complete-section rule, context suppression/selection,
//!     rendered-section capture for admission)
//!   - `upstream/dsh/packages/core/system-prompt/src/admission.ts:7-194`
//!     (`RenderedSection`, `SystemAdmission`, `assertDistinctSections`,
//!     `assembleSystemAdmission`, replace/rebuild presentations)
//!   - `upstream/dsh/packages/core/system-prompt/src/projection.ts:8-73`
//!     (`CommittedSection`, `SectionAdmissions`, projection fold,
//!     key `systemSections`, state version 4)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero IO; providers/waterfall/session access stay with the host)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, byte caps
//!     before scanning, zero panics on untrusted input; upstream throws,
//!     here a structured five-field error per `AGENTS.md` §6)
//!   - Prompt/context/variable text never enters `Debug` or errors
//!     (lengths only).
//! - **Order-constant cross-check** (already copied by sibling crates, values
//!   verified identical): `BEHAVIOR_PROGRESS_UPDATES = 100`
//!   (harness-progress-updates), `TOOL_LSP = 2200` (harness-lsp),
//!   `HARNESS_SOURCE = 10000` / `WEB_SURFACE = 10100` sections and
//!   `HARNESS_SOURCE = 200` / `WEB_SURFACE = 210` contexts
//!   (harness-dev-context), `WORKING_DIRECTORY = 100` context
//!   (harness-working-directory-context), `DELIVERABLE_FILE_REFERENCES`
//!   key (harness-deliverable-file-references; value 9000 here).
//! - **Known differences** (`docs/tasks/M2-batch26.yaml`): Cordis service,
//!   scoped layers, assemble waterfall, provider callbacks, session-log and
//!   projection-cache wiring are deferred to the host batch; text providers
//!   arrive pre-resolved. JS `number` orders become `f64` with fail-closed
//!   finite checks (upstream validates at registration only). Bar v2 caps
//!   (section/context/variable counts, per-text and total bytes, name bytes)
//!   reject oversize input instead of scanning unbounded strings. Admission
//!   returns message *parts* (trimmed text blocks + section states) instead
//!   of constructing LLM messages; the projection fold fail-closes on a
//!   missing/out-of-range `contentIndex` where upstream trusts session
//!   validation (`projection.ts:33-36`). Error diagnostics redact prompt
//!   snippets upstream embeds in messages. JS `trim` is emulated including
//!   U+FEFF; other exotic JS whitespace code points follow Rust
//!   `char::is_whitespace`.
//! - Authored by Muse under the batch26 quota-degradation rule (agy 429;
//!   see `docs/tasks/M2-batch26.yaml`).

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

/// Projection key for committed system sections (`projection.ts:68`).
pub const PROJECTION_KEY: &str = "systemSections";
/// Projection state version (`projection.ts:69`).
pub const STATE_VERSION: u32 = 4;
/// Persona prefix section name (`index.ts:249`).
pub const PERSONA_PREFIX_SECTION: &str = "deployment:persona-prefix";
/// Persona suffix section name (`index.ts:252`).
pub const PERSONA_SUFFIX_SECTION: &str = "deployment:persona-suffix";
/// Harness identity section name (`index.ts:538`).
pub const HARNESS_IDENTITY_SECTION: &str = "harness:identity";
/// Fixed harness identity text (`index.ts:540`).
pub const HARNESS_IDENTITY_TEXT: &str = "You are an AI agent powered by DeepSeek Harness.";
/// Reserved tool-order marker for unlisted tools (`index.ts:261`).
pub const TOOL_ORDER_REST: &str = "<unlisted-tools>";
/// Runtime-context snapshot header (`index.ts:393`).
pub const CONTEXT_SNAPSHOT_HEADER: &str =
    "Current runtime context. This snapshot supersedes earlier runtime-context snapshots.";

/// Bar v2 cap on sections in one assembly/admission.
pub const MAX_SECTIONS: usize = 1_024;
/// Bar v2 cap on contexts in one assembly.
pub const MAX_CONTEXTS: usize = 1_024;
/// Bar v2 cap on variables in one assembly.
pub const MAX_VARIABLES: usize = 1_024;
/// Bar v2 cap on tools / configured tool-order entries.
pub const MAX_TOOLS: usize = 4_096;
/// Bar v2 cap on one section/context/variable name, in bytes.
pub const MAX_NAME_BYTES: usize = 256;
/// Bar v2 cap on one text contribution, in bytes.
pub const MAX_TEXT_BYTES: usize = 1_048_576;
/// Bar v2 cap on one rendered/admitted output, in bytes.
pub const MAX_OUTPUT_BYTES: usize = 4_194_304;
/// Bar v2 cap on `{{variable}}` references resolved in one text.
pub const MAX_VARIABLE_REFS: usize = 4_096;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Centrally allocated prompt-section positions (`index.ts:192-227`), in
/// declaration order. Values match sibling crates that copied them earlier
/// (see module docs).
pub const SECTION_ORDERS: &[(&str, i32)] = &[
    ("HARNESS_IDENTITY", -1000),
    ("DEPLOYMENT_PERSONA_PREFIX", 0),
    ("BEHAVIOR_PROGRESS_UPDATES", 100),
    ("PLAN_POLICY", 500),
    ("TEAM_POLICY", 600),
    ("PTC_ONLY", 800),
    ("FILE_REFERENCE", 900),
    ("TOOL_BASH", 1000),
    ("TOOL_PWSH", 1010),
    ("TOOL_READ", 1100),
    ("TOOL_WRITE", 1200),
    ("TOOL_EDIT", 1300),
    ("TOOL_APPLY_PATCH", 1350),
    ("TOOL_GLOB", 1400),
    ("TOOL_GREP", 1500),
    ("TOOL_JOBS", 1600),
    ("TOOL_PTY", 1700),
    ("TOOL_PTY_PANEL", 1710),
    ("TOOL_WEB_SEARCH", 2000),
    ("TOOL_WEB_FETCH", 2100),
    ("TOOL_LSP", 2200),
    ("TOOL_SESSION_QUERY", 2300),
    ("TOOL_GOAL", 2400),
    ("TOOL_SCHEDULE", 2500),
    ("TOOL_SUBAGENT", 2800),
    ("TOOL_REPORT", 2900),
    ("TOOL_COMPUTER_USE", 3000),
    ("MCP_SERVERS", 3100),
    ("TOOLS_SDK", 5000),
    ("DELIVERABLE_FILE_REFERENCES", 9000),
    ("HARNESS_SOURCE", 10000),
    ("WEB_SURFACE", 10100),
    ("DEPLOYMENT_PERSONA_SUFFIX", 10200),
];

/// Centrally allocated runtime-context positions (`index.ts:232-243`), in
/// declaration order. (101 is taken by the execution-host context, placed by
/// offset from the working directory; it has no central name upstream.)
pub const CONTEXT_ORDERS: &[(&str, i32)] = &[
    ("WORKING_DIRECTORY", 100),
    ("OTHER_DIRECTORIES", 105),
    ("SANDBOX_POLICY", 110),
    ("APPROVAL_POLICY", 115),
    ("SUBAGENT_DELEGATION", 120),
    ("HARNESS_SOURCE", 200),
    ("WEB_SURFACE", 210),
    ("PLUGIN_CLIS", 220),
];

/// Closed machine-routable error codes for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SystemPromptErrorCode {
    /// Unknown `SECTION_ORDERS` / `CONTEXT_ORDERS` name.
    UnknownOrderName,
    /// A section/context order was not finite (`index.ts:582-584,627-629`).
    NonFiniteOrder,
    /// Retirement notice empty after trimming (`index.ts:585-587`).
    EmptyRetirement,
    /// Invalid prompt variable name (`index.ts:675-677`).
    InvalidVariableName,
    /// Malformed `{{...}}` reference (`index.ts:428-439`).
    MalformedVariableRef,
    /// Reference to an unregistered variable (`index.ts:441-444`).
    UnknownVariable,
    /// Registered variable without a value (`index.ts:446-448`).
    UndefinedVariable,
    /// Empty or duplicate assembled section name (`admission.ts:72-79`).
    DuplicateSection,
    /// More than one complete section (`index.ts:812-815`).
    MultipleCompleteSections,
    /// Duplicate tool-order entry or missing rest marker (`index.ts:268-279`).
    InvalidToolOrder,
    /// Reserved/unregistered tool name in ordering (`index.ts:287-295`).
    UnknownTool,
    /// Projection event referenced a missing content block
    /// (`projection.ts:33-36`, fail-closed here).
    InvalidContentIndex,
    /// Bar v2 count/byte cap exceeded.
    LimitExceeded,
}

impl SystemPromptErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownOrderName => "UNKNOWN_ORDER_NAME",
            Self::NonFiniteOrder => "NON_FINITE_ORDER",
            Self::EmptyRetirement => "EMPTY_RETIREMENT",
            Self::InvalidVariableName => "INVALID_VARIABLE_NAME",
            Self::MalformedVariableRef => "MALFORMED_VARIABLE_REF",
            Self::UnknownVariable => "UNKNOWN_VARIABLE",
            Self::UndefinedVariable => "UNDEFINED_VARIABLE",
            Self::DuplicateSection => "DUPLICATE_SECTION",
            Self::MultipleCompleteSections => "MULTIPLE_COMPLETE_SECTIONS",
            Self::InvalidToolOrder => "INVALID_TOOL_ORDER",
            Self::UnknownTool => "UNKNOWN_TOOL",
            Self::InvalidContentIndex => "INVALID_CONTENT_INDEX",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }
    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "UNKNOWN_ORDER_NAME" => Self::UnknownOrderName,
            "NON_FINITE_ORDER" => Self::NonFiniteOrder,
            "EMPTY_RETIREMENT" => Self::EmptyRetirement,
            "INVALID_VARIABLE_NAME" => Self::InvalidVariableName,
            "MALFORMED_VARIABLE_REF" => Self::MalformedVariableRef,
            "UNKNOWN_VARIABLE" => Self::UnknownVariable,
            "UNDEFINED_VARIABLE" => Self::UndefinedVariable,
            "DUPLICATE_SECTION" => Self::DuplicateSection,
            "MULTIPLE_COMPLETE_SECTIONS" => Self::MultipleCompleteSections,
            "INVALID_TOOL_ORDER" => Self::InvalidToolOrder,
            "UNKNOWN_TOOL" => Self::UnknownTool,
            "INVALID_CONTENT_INDEX" => Self::InvalidContentIndex,
            "LIMIT_EXCEEDED" => Self::LimitExceeded,
            _ => return None,
        })
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries prompt text.
#[derive(Clone, PartialEq, Eq)]
pub struct SystemPromptError {
    /// Machine-routable failure class.
    pub code: SystemPromptErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (names/lengths only, no prompt text).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl SystemPromptError {
    fn new(
        code: SystemPromptErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: code.as_str().to_string(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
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

impl fmt::Debug for SystemPromptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPromptError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for SystemPromptError {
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

impl std::error::Error for SystemPromptError {}

type Result<T> = std::result::Result<T, SystemPromptError>;

fn limit_err(what: &str, found: usize, cap: usize, location: &'static str) -> SystemPromptError {
    SystemPromptError::new(
        SystemPromptErrorCode::LimitExceeded,
        format!("{what} within cap {cap}"),
        format!("{what}={found}"),
        location,
        "reduce the assembly size or split the contribution",
    )
}

fn check_count(what: &str, found: usize, cap: usize, location: &'static str) -> Result<()> {
    if found > cap {
        return Err(limit_err(what, found, cap, location));
    }
    Ok(())
}

fn check_name(name: &str, location: &'static str) -> Result<()> {
    check_count("name_bytes", name.len(), MAX_NAME_BYTES, location)
}

fn check_text(text: &str, location: &'static str) -> Result<()> {
    check_count("text_bytes", text.len(), MAX_TEXT_BYTES, location)
}

fn check_order(order: f64, kind: &str, name: &str, location: &'static str) -> Result<()> {
    if !order.is_finite() {
        return Err(SystemPromptError::new(
            SystemPromptErrorCode::NonFiniteOrder,
            format!("prompt {kind} order must be a finite number"),
            format!("{kind} name_len={} order={order}", name.len()),
            location,
            "use a finite order, e.g. a SECTION_ORDERS/CONTEXT_ORDERS value",
        ));
    }
    Ok(())
}

/// Checked output-size accounting (Bar v2): fail before allocating past cap.
fn checked_output_total(total: usize, add: usize, location: &'static str) -> Result<usize> {
    let next = total.checked_add(add).ok_or_else(|| {
        limit_err("output_bytes", usize::MAX, MAX_OUTPUT_BYTES, location)
    })?;
    if next > MAX_OUTPUT_BYTES {
        return Err(limit_err("output_bytes", next, MAX_OUTPUT_BYTES, location));
    }
    Ok(next)
}

/// Resolve a centrally allocated section position (`index.ts:607-609`,
/// `getSectionOrder`); unknown names fail closed instead of yielding
/// `undefined` as an untyped JS lookup would.
pub fn section_order(name: &str) -> Result<i32> {
    SECTION_ORDERS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| *value)
        .ok_or_else(|| {
            SystemPromptError::new(
                SystemPromptErrorCode::UnknownOrderName,
                "a SECTION_ORDERS name (index.ts:192-227)",
                format!("name_len={}", name.len()),
                "harness-system-prompt::section_order (index.ts:607-609)",
                "use a centrally allocated section order name",
            )
        })
}

/// Resolve a centrally allocated context position (`index.ts:616-618`,
/// `getContextOrder`).
pub fn context_order(name: &str) -> Result<i32> {
    CONTEXT_ORDERS
        .iter()
        .find(|(key, _)| *key == name)
        .map(|(_, value)| *value)
        .ok_or_else(|| {
            SystemPromptError::new(
                SystemPromptErrorCode::UnknownOrderName,
                "a CONTEXT_ORDERS name (index.ts:232-243)",
                format!("name_len={}", name.len()),
                "harness-system-prompt::context_order (index.ts:616-618)",
                "use a centrally allocated context order name",
            )
        })
}

/// JS `String.prototype.trim` approximation: Rust whitespace plus U+FEFF,
/// which JS trims but Rust `char::is_whitespace` does not.
fn trim_js(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

/// Code-unit name comparison (`index.ts:302-305`): UTF-16 code units, so the
/// order is identical on every machine (differs from Rust `str` order for
/// astral characters vs U+E000..=U+FFFF).
pub fn compare_names(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn compare_orders(a: f64, b: f64) -> Ordering {
    // Callers validate finiteness first; Equal keeps this total regardless.
    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
}

/// One contributed section definition, text pre-resolved by the host
/// (`index.ts:65-101`; provider callbacks are host wiring).
#[derive(Clone, PartialEq)]
pub struct PromptSection {
    /// Logical source name.
    pub name: String,
    /// Ascending placement; equal orders use code-unit name order.
    pub order: f64,
    /// Resolved text; may reference `{{variable}}`s unless not interpolated.
    pub text: String,
    /// Whether to interpolate prompt variables; `None` defaults to true.
    pub interpolate: Option<bool>,
    /// Treat as the complete system prompt (`index.ts:83-91`).
    pub complete: Option<bool>,
    /// Optional notice before changed text; blank suppresses it.
    pub replacement: Option<String>,
    /// Literal retirement notice, nonempty after trimming when present.
    pub retirement: Option<String>,
}

impl fmt::Debug for PromptSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptSection")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("text_len", &self.text.len())
            .field("interpolate", &self.interpolate)
            .field("complete", &self.complete)
            .field("replacement_len", &self.replacement.as_ref().map(String::len))
            .field("retirement_len", &self.retirement.as_ref().map(String::len))
            .finish()
    }
}

/// One contributed dynamic-context definition, text pre-resolved
/// (`index.ts:113-125`).
#[derive(Clone, PartialEq)]
pub struct PromptContext {
    /// Unique name.
    pub name: String,
    /// Ascending placement.
    pub order: f64,
    /// Resolved text; empty contributes nothing.
    pub text: String,
    /// Whether to interpolate prompt variables; `None` defaults to true.
    pub interpolate: Option<bool>,
    /// Keep when optional runtime context is disabled.
    pub required: Option<bool>,
}

impl fmt::Debug for PromptContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptContext")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("text_len", &self.text.len())
            .field("interpolate", &self.interpolate)
            .field("required", &self.required)
            .finish()
    }
}

/// One section of an assembly with text resolved (`index.ts:127-143`).
#[derive(Clone, PartialEq)]
pub struct AssembledSection {
    /// This contribution exclusively supersedes earlier sections.
    pub complete: Option<bool>,
    /// Notice preceding an ordinary update.
    pub replacement: Option<String>,
    /// This literal text retires a disposed registration.
    pub retire: Option<bool>,
    /// Placement retained for canonical history reconstruction.
    pub order: f64,
    /// The contributing section's unique name.
    pub name: String,
    /// Resolved, not yet interpolated text.
    pub text: String,
    /// Whether to interpolate; `None` defaults to true.
    pub interpolate: Option<bool>,
}

impl fmt::Debug for AssembledSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssembledSection")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("text_len", &self.text.len())
            .field("complete", &self.complete)
            .field("retire", &self.retire)
            .field("interpolate", &self.interpolate)
            .field("replacement_len", &self.replacement.as_ref().map(String::len))
            .finish()
    }
}

/// One resolved dynamic context contribution (`index.ts:145-153`).
#[derive(Clone, PartialEq, Eq)]
pub struct AssembledContext {
    /// The contributing context's unique name.
    pub name: String,
    /// Resolved text before variable interpolation.
    pub text: String,
    /// Whether to interpolate; `None` defaults to true.
    pub interpolate: Option<bool>,
}

impl fmt::Debug for AssembledContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AssembledContext")
            .field("name", &self.name)
            .field("text_len", &self.text.len())
            .field("interpolate", &self.interpolate)
            .finish()
    }
}

/// Prompt presentation the waterfall may transform (`index.ts:168-172`).
/// Variables keep registration order; a later entry shadows an earlier one
/// with the same name, as a JS record assignment would (`index.ts:786-791`).
#[derive(Clone, PartialEq, Default)]
pub struct PromptPresentation {
    /// Assembled sections (uninterpolated).
    pub sections: Vec<AssembledSection>,
    /// Assembled contexts (uninterpolated).
    pub contexts: Vec<AssembledContext>,
    /// Variable values; `None` is a registered-but-undefined variable.
    pub variables: Vec<(String, Option<String>)>,
}

impl fmt::Debug for PromptPresentation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptPresentation")
            .field("sections", &self.sections.len())
            .field("contexts", &self.contexts.len())
            .field("variables", &self.variables.len())
            .finish()
    }
}

/// One rendered runtime-context contribution (`renderContextSections`,
/// `index.ts:406-413`; upstream type is `ContextSnapshotSection` from the
/// LLM package).
#[derive(Clone, PartialEq, Eq)]
pub struct ContextSnapshotSection {
    /// Contributing context name.
    pub name: String,
    /// Rendered text (not trimmed, matching upstream).
    pub text: String,
}

impl fmt::Debug for ContextSnapshotSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContextSnapshotSection")
            .field("name", &self.name)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// Deployment config fragment with upstream defaults (`index.ts:505-512`).
#[derive(Clone, PartialEq, Eq)]
pub struct SystemPromptConfig {
    /// Include the fixed harness identity (default true).
    pub include_harness_identity: bool,
    /// Include optional runtime-context snapshots (default true).
    pub include_runtime_context: bool,
    /// Persona prefix template (default empty).
    pub persona_prefix: String,
    /// Persona suffix template (default empty).
    pub persona_suffix: String,
    /// Configured tool order; `None` is lexicographic (`index.ts:343-353`).
    pub tool_order: Option<Vec<String>>,
}

impl Default for SystemPromptConfig {
    fn default() -> Self {
        Self {
            include_harness_identity: true,
            include_runtime_context: true,
            persona_prefix: String::new(),
            persona_suffix: String::new(),
            tool_order: None,
        }
    }
}

impl fmt::Debug for SystemPromptConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemPromptConfig")
            .field("include_harness_identity", &self.include_harness_identity)
            .field("include_runtime_context", &self.include_runtime_context)
            .field("persona_prefix_len", &self.persona_prefix.len())
            .field("persona_suffix_len", &self.persona_suffix.len())
            .field(
                "tool_order_len",
                &self.tool_order.as_ref().map(Vec::len),
            )
            .finish()
    }
}

impl SystemPromptConfig {
    /// The three constructor-registered sections (`index.ts:537-551`):
    /// identity (empty text when disabled), persona prefix, persona suffix.
    pub fn builtin_sections(&self) -> Vec<AssembledSection> {
        let section = |name: &str, order_name: &str, text: String| AssembledSection {
            complete: None,
            replacement: None,
            retire: None,
            // Central constants are known-present; 0.0 is unreachable.
            order: f64::from(section_order(order_name).unwrap_or(0)),
            name: name.to_string(),
            text,
            interpolate: None,
        };
        vec![
            section(
                HARNESS_IDENTITY_SECTION,
                "HARNESS_IDENTITY",
                if self.include_harness_identity {
                    HARNESS_IDENTITY_TEXT.to_string()
                } else {
                    String::new()
                },
            ),
            section(
                PERSONA_PREFIX_SECTION,
                "DEPLOYMENT_PERSONA_PREFIX",
                self.persona_prefix.clone(),
            ),
            section(
                PERSONA_SUFFIX_SECTION,
                "DEPLOYMENT_PERSONA_SUFFIX",
                self.persona_suffix.clone(),
            ),
        ]
    }
}

/// Whether `name` matches `/^[a-z][a-z0-9_]*$/` (`index.ts:255`).
pub fn is_valid_variable_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Validate a variable registration name (`index.ts:674-677`).
pub fn validate_variable_name(name: &str) -> Result<()> {
    check_name(name, "harness-system-prompt::validate_variable_name (index.ts:674)")?;
    if !is_valid_variable_name(name) {
        return Err(SystemPromptError::new(
            SystemPromptErrorCode::InvalidVariableName,
            "variable name matching [a-z][a-z0-9_]*",
            format!("name_len={}", name.len()),
            "harness-system-prompt::validate_variable_name (index.ts:675-677)",
            "rename the variable to lowercase snake_case starting with a letter",
        ));
    }
    Ok(())
}

/// Validate a section registration (`index.ts:581-587`): finite order and,
/// when present, a retirement notice nonempty after trimming.
pub fn validate_prompt_section(section: &PromptSection) -> Result<()> {
    check_name(&section.name, "harness-system-prompt::validate_prompt_section (index.ts:581)")?;
    check_text(&section.text, "harness-system-prompt::validate_prompt_section (index.ts:581)")?;
    check_order(
        section.order,
        "section",
        &section.name,
        "harness-system-prompt::validate_prompt_section (index.ts:582-584)",
    )?;
    if let Some(retirement) = &section.retirement {
        check_text(retirement, "harness-system-prompt::validate_prompt_section (index.ts:585)")?;
        if trim_js(retirement).is_empty() {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::EmptyRetirement,
                "retirement notice nonempty after trimming",
                format!("section name_len={} retirement_len={}", section.name.len(), retirement.len()),
                "harness-system-prompt::validate_prompt_section (index.ts:585-587)",
                "supply literal retirement text or omit it for the default notice",
            ));
        }
    }
    Ok(())
}

/// Validate a context registration (`index.ts:626-629`): finite order.
pub fn validate_prompt_context(context: &PromptContext) -> Result<()> {
    check_name(&context.name, "harness-system-prompt::validate_prompt_context (index.ts:626)")?;
    check_text(&context.text, "harness-system-prompt::validate_prompt_context (index.ts:626)")?;
    check_order(
        context.order,
        "context",
        &context.name,
        "harness-system-prompt::validate_prompt_context (index.ts:627-629)",
    )
}

/// Default retirement notice naming the section (`index.ts:778`).
pub fn default_retirement_notice(name: &str) -> String {
    format!("The earlier instructions from {name} no longer apply.")
}

fn validate_presentation(presentation: &PromptPresentation, location: &'static str) -> Result<()> {
    check_count("sections", presentation.sections.len(), MAX_SECTIONS, location)?;
    check_count("contexts", presentation.contexts.len(), MAX_CONTEXTS, location)?;
    check_count("variables", presentation.variables.len(), MAX_VARIABLES, location)?;
    for section in &presentation.sections {
        check_name(&section.name, location)?;
        check_text(&section.text, location)?;
        check_order(section.order, "section", &section.name, location)?;
    }
    for context in &presentation.contexts {
        check_name(&context.name, location)?;
        check_text(&context.text, location)?;
    }
    for (name, value) in &presentation.variables {
        check_name(name, location)?;
        if let Some(value) = value {
            check_text(value, location)?;
        }
    }
    Ok(())
}

/// Interpolate strict `{{variable}}` references in one section/context
/// (`index.ts:416-453`, private upstream; exposed for host wiring).
/// Malformed, unknown, or undefined references fail; a lone `{{` without any
/// later `}}` is literal prose, and substituted values are not rescanned.
/// `kind` is `"section"` or `"context"` for diagnostics.
pub fn interpolate_prompt_text(
    owner_name: &str,
    kind: &str,
    text: &str,
    variables: &[(String, Option<String>)],
) -> Result<String> {
    const LOC: &str = "harness-system-prompt::interpolate_prompt_text (index.ts:416-453)";
    check_name(owner_name, LOC)?;
    check_text(text, LOC)?;
    check_count("variables", variables.len(), MAX_VARIABLES, LOC)?;
    let mut result = String::new();
    let mut total = 0usize;
    let mut refs = 0usize;
    let mut last = 0usize;
    while let Some(rel) = text.get(last..).and_then(|rest| rest.find("{{")) {
        let open = last + rel;
        let after_open = open + 2;
        // GROUP_AT = /^\{\{([^{}]*)\}\}/ at the scan position (index.ts:258).
        let group_end = text.get(after_open..).and_then(|rest| {
            let close = rest.find("}}")?;
            let inner = rest.get(..close)?;
            if inner.contains('{') || inner.contains('}') {
                None
            } else {
                Some((inner, after_open + close + 2))
            }
        });
        let Some((name, group_end)) = group_end else {
            // A later closing brace makes this malformed; otherwise literal.
            if text.get(after_open..).is_some_and(|rest| rest.contains("}}")) {
                return Err(SystemPromptError::new(
                    SystemPromptErrorCode::MalformedVariableRef,
                    "complete simple {{name}} groups",
                    format!("{kind} name_len={} at byte {open}", owner_name.len()),
                    LOC,
                    "write references as {{name}} with no nested braces",
                ));
            }
            total = checked_output_total(total, after_open - last, LOC)?;
            result.push_str(text.get(last..after_open).unwrap_or_default());
            last = after_open;
            continue;
        };
        if !is_valid_variable_name(name) {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::MalformedVariableRef,
                "variable names matching [a-z][a-z0-9_]*",
                format!("{kind} name_len={} ref_name_len={}", owner_name.len(), name.len()),
                LOC,
                "rename the reference to lowercase snake_case starting with a letter",
            ));
        }
        refs = refs.checked_add(1).ok_or_else(|| limit_err("variable_refs", usize::MAX, MAX_VARIABLE_REFS, LOC))?;
        check_count("variable_refs", refs, MAX_VARIABLE_REFS, LOC)?;
        // Last registration wins; presence is distinct from a value.
        let found = variables.iter().rev().find(|(key, _)| key == name);
        let Some((_, value)) = found else {
            let known: Vec<&str> = variables.iter().map(|(key, _)| key.as_str()).collect();
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::UnknownVariable,
                format!("a registered prompt variable; registered: {}", if known.is_empty() { "(none)".to_string() } else { known.join(", ") }),
                format!("{{{{{name}}}}} in {kind} name_len={}", owner_name.len()),
                LOC,
                "register the variable or fix the reference name",
            ));
        };
        let Some(value) = value else {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::UndefinedVariable,
                "a value for this assembly",
                format!("{{{{{name}}}}} in {kind} name_len={}", owner_name.len()),
                LOC,
                "supply a value for the variable in this assembly",
            ));
        };
        check_text(value, LOC)?;
        total = checked_output_total(total, (open - last).saturating_add(value.len()), LOC)?;
        result.push_str(text.get(last..open).unwrap_or_default());
        result.push_str(value);
        last = group_end;
    }
    total = checked_output_total(total, text.len() - last, LOC)?;
    let _ = total;
    result.push_str(text.get(last..).unwrap_or_default());
    Ok(result)
}

fn render_one(
    owner_name: &str,
    kind: &str,
    text: &str,
    interpolate: Option<bool>,
    variables: &[(String, Option<String>)],
) -> Result<String> {
    if interpolate == Some(false) {
        check_text(text, "harness-system-prompt::render (index.ts:367,410)")?;
        Ok(text.to_string())
    } else {
        interpolate_prompt_text(owner_name, kind, text, variables)
    }
}

/// Render the prompt: drop retired sections, interpolate (unless literal),
/// trim each section, drop empty text, join with blank lines
/// (`index.ts:365-371`). `''` when all sections are empty.
pub fn render_prompt(presentation: &PromptPresentation) -> Result<String> {
    const LOC: &str = "harness-system-prompt::render_prompt (index.ts:365-371)";
    validate_presentation(presentation, LOC)?;
    let mut parts: Vec<String> = Vec::new();
    let mut total = 0usize;
    for section in presentation.sections.iter().filter(|s| s.retire != Some(true)) {
        let rendered = render_one(&section.name, "section", &section.text, section.interpolate, &presentation.variables)?;
        let trimmed = trim_js(&rendered);
        if !trimmed.is_empty() {
            total = checked_output_total(total, trimmed.len().saturating_add(2), LOC)?;
            parts.push(trimmed.to_string());
        }
    }
    let _ = total;
    Ok(parts.join("\n\n"))
}

/// Rendered named context contributions, non-empty only, untrimmed
/// (`index.ts:406-413`).
pub fn render_context_sections(
    presentation: &PromptPresentation,
) -> Result<Vec<ContextSnapshotSection>> {
    const LOC: &str = "harness-system-prompt::render_context_sections (index.ts:406-413)";
    validate_presentation(presentation, LOC)?;
    let mut out = Vec::new();
    let mut total = 0usize;
    for context in &presentation.contexts {
        let text = render_one(&context.name, "context", &context.text, context.interpolate, &presentation.variables)?;
        if !text.is_empty() {
            total = checked_output_total(total, text.len().saturating_add(2), LOC)?;
            out.push(ContextSnapshotSection {
                name: context.name.clone(),
                text,
            });
        }
    }
    let _ = total;
    Ok(out)
}

/// Join rendered context sections under the snapshot header, or `''` when
/// none (`index.ts:390-394`).
pub fn join_context_sections(sections: &[ContextSnapshotSection]) -> Result<String> {
    const LOC: &str = "harness-system-prompt::join_context_sections (index.ts:390-394)";
    check_count("contexts", sections.len(), MAX_CONTEXTS, LOC)?;
    let mut total = 0usize;
    for section in sections {
        check_name(&section.name, LOC)?;
        check_text(&section.text, LOC)?;
        total = checked_output_total(total, section.text.len().saturating_add(2), LOC)?;
    }
    let _ = total;
    let body = sections
        .iter()
        .map(|section| section.text.as_str())
        .collect::<Vec<_>>()
        .join("\n\n");
    if body.is_empty() {
        return Ok(String::new());
    }
    Ok(format!("{CONTEXT_SNAPSHOT_HEADER}\n\n{body}"))
}

/// Render the complete dynamic context snapshot (`index.ts:378-380`).
pub fn render_context_snapshot(presentation: &PromptPresentation) -> Result<String> {
    join_context_sections(&render_context_sections(presentation)?)
}

/// Order sections by placement, then code-unit name (`index.ts:307-310`,
/// applied at `index.ts:811,841`). Stable for full ties.
pub fn sort_sections(sections: &mut [AssembledSection]) -> Result<()> {
    const LOC: &str = "harness-system-prompt::sort_sections (index.ts:307-310)";
    check_count("sections", sections.len(), MAX_SECTIONS, LOC)?;
    for section in sections.iter() {
        check_name(&section.name, LOC)?;
        check_order(section.order, "section", &section.name, LOC)?;
    }
    sections.sort_by(|a, b| {
        compare_orders(a.order, b.order).then_with(|| compare_names(&a.name, &b.name))
    });
    Ok(())
}

/// Select and order contexts for an assembly (`index.ts:829-832`): when
/// runtime context is suppressed only `required` contexts remain; ascending
/// order, stable for ties (upstream sorts by order only).
pub fn select_contexts(
    contexts: &[PromptContext],
    runtime_context_suppressed: bool,
) -> Result<Vec<AssembledContext>> {
    const LOC: &str = "harness-system-prompt::select_contexts (index.ts:829-832)";
    check_count("contexts", contexts.len(), MAX_CONTEXTS, LOC)?;
    let mut selected: Vec<&PromptContext> = Vec::new();
    for context in contexts {
        validate_prompt_context(context)?;
        if !runtime_context_suppressed || context.required == Some(true) {
            selected.push(context);
        }
    }
    selected.sort_by(|a, b| compare_orders(a.order, b.order));
    Ok(selected
        .into_iter()
        .map(|context| AssembledContext {
            name: context.name.clone(),
            text: context.text.clone(),
            interpolate: context.interpolate,
        })
        .collect())
}

/// The single effective complete section, if any; more than one fails
/// (`index.ts:811-815,843-846`).
pub fn single_complete_section<'a>(
    sections: &'a [AssembledSection],
) -> Result<Option<&'a AssembledSection>> {
    const LOC: &str = "harness-system-prompt::single_complete_section (index.ts:812-815)";
    check_count("sections", sections.len(), MAX_SECTIONS, LOC)?;
    let mut found: Option<&AssembledSection> = None;
    for section in sections.iter().filter(|s| s.complete == Some(true)) {
        check_name(&section.name, LOC)?;
        if let Some(first) = found {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::MultipleCompleteSections,
                "at most one complete prompt section",
                format!("complete sections include name_len={} and name_len={}", first.name.len(), section.name.len()),
                LOC,
                "keep one complete section or mark the others ordinary",
            ));
        }
        found = Some(section);
    }
    Ok(found)
}

/// Validate duplicate names and the required rest marker in a configured
/// tool order (`index.ts:268-279`). `None` is no configured order.
pub fn validate_tool_order(tool_order: Option<&[String]>) -> Result<Option<Vec<String>>> {
    const LOC: &str = "harness-system-prompt::validate_tool_order (index.ts:268-279)";
    let Some(tool_order) = tool_order else {
        return Ok(None);
    };
    check_count("tool_order", tool_order.len(), MAX_TOOLS, LOC)?;
    let mut seen: Vec<&str> = Vec::new();
    for name in tool_order {
        check_name(name, LOC)?;
        if seen.contains(&name.as_str()) {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::InvalidToolOrder,
                "each tool listed at most once",
                format!("duplicate tool name_len={}", name.len()),
                LOC,
                "remove the duplicate toolOrder entry",
            ));
        }
        seen.push(name.as_str());
    }
    if !seen.contains(&TOOL_ORDER_REST) {
        return Err(SystemPromptError::new(
            SystemPromptErrorCode::InvalidToolOrder,
            format!("toolOrder containing the \"{TOOL_ORDER_REST}\" rest entry"),
            format!("entries={} without rest marker", tool_order.len()),
            LOC,
            "add the rest entry where unlisted tools are inserted",
        ));
    }
    Ok(Some(tool_order.to_vec()))
}

/// Apply configured tool order to tool names (`index.ts:286-300`): unlisted
/// tools insert lexicographically (code-unit) at the rest marker; unknown
/// configured names fail, known-but-absent names are skipped; without a
/// configured order the result is lexicographic.
pub fn order_tools(
    tools: &[String],
    tool_order: Option<&[String]>,
    known_names: &[String],
) -> Result<Vec<String>> {
    const LOC: &str = "harness-system-prompt::order_tools (index.ts:286-300)";
    check_count("tools", tools.len(), MAX_TOOLS, LOC)?;
    check_count("known_names", known_names.len(), MAX_TOOLS, LOC)?;
    for name in tools.iter().chain(known_names.iter()) {
        check_name(name, LOC)?;
    }
    if tools.iter().any(|name| name == TOOL_ORDER_REST) {
        return Err(SystemPromptError::new(
            SystemPromptErrorCode::UnknownTool,
            "tool names other than the reserved rest entry",
            format!("reserved tool name \"{TOOL_ORDER_REST}\" returned by a provider"),
            LOC,
            "rename the tool; the rest entry is reserved for toolOrder",
        ));
    }
    let Some(tool_order) = validate_tool_order(tool_order)? else {
        let mut sorted = tools.to_vec();
        sorted.sort_by(|a, b| compare_names(a, b));
        return Ok(sorted);
    };
    let unknown: Vec<&str> = tool_order
        .iter()
        .map(String::as_str)
        .filter(|name| *name != TOOL_ORDER_REST && !known_names.iter().any(|known| known == name))
        .collect();
    if !unknown.is_empty() {
        let mut known_sorted: Vec<&str> = known_names.iter().map(String::as_str).collect();
        known_sorted.sort_by(|a, b| compare_names(a, b));
        return Err(SystemPromptError::new(
            SystemPromptErrorCode::UnknownTool,
            format!(
                "registered tool names; known tools: {}",
                if known_sorted.is_empty() { "(none)".to_string() } else { known_sorted.join(", ") }
            ),
            format!("unregistered toolOrder entries={}", unknown.len()),
            LOC,
            "fix toolOrder to list only registered tools plus the rest entry",
        ));
    }
    let mut rest: Vec<String> = tools
        .iter()
        .filter(|name| !tool_order.contains(name))
        .cloned()
        .collect();
    rest.sort_by(|a, b| compare_names(a, b));
    let mut out: Vec<String> = Vec::new();
    for name in &tool_order {
        if name == TOOL_ORDER_REST {
            out.extend(rest.iter().cloned());
        } else {
            out.extend(tools.iter().filter(|tool| *tool == name).cloned());
        }
    }
    Ok(out)
}

/// Effective instructions contributed by one source (`projection.ts:9-13`).
#[derive(Clone, PartialEq)]
pub struct CommittedSection {
    /// Source name.
    pub name: String,
    /// Placement order.
    pub order: f64,
    /// Committed (trimmed) instruction text.
    pub text: String,
}

impl fmt::Debug for CommittedSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommittedSection")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// Committed system instructions recovered from the session log
/// (`projection.ts:16-21`).
#[derive(Clone, PartialEq, Default)]
pub struct SectionAdmissions {
    /// Committed sections in fold (Map insertion) order.
    pub sections: Vec<CommittedSection>,
    /// Whether a complete section currently supersedes all earlier ones.
    pub complete: bool,
    /// Whether compaction or a sectionless system message requires a reset.
    pub needs_rebuild: bool,
}

impl fmt::Debug for SectionAdmissions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SectionAdmissions")
            .field("sections", &self.sections.len())
            .field("complete", &self.complete)
            .field("needs_rebuild", &self.needs_rebuild)
            .finish()
    }
}

impl SectionAdmissions {
    /// Empty initial projection state (`projection.ts:29-31`).
    pub fn empty() -> Self {
        Self::default()
    }
}

/// Captured instruction text or a source's retirement notice
/// (`admission.ts:8-20`).
#[derive(Clone, PartialEq)]
pub enum RenderedSection {
    /// Active contribution.
    Active {
        /// Source name.
        name: String,
        /// Placement order.
        order: f64,
        /// Trimmed instruction text (possibly empty = withdrawn).
        text: String,
        /// Trimmed replacement notice; `None`/blank suppresses the notice.
        replacement: Option<String>,
        /// Whether this is the complete system prompt.
        complete: bool,
    },
    /// Retired contribution carrying its notice.
    Retired {
        /// Source name.
        name: String,
        /// Placement order of the retired definition.
        order: f64,
        /// Trimmed retirement notice.
        notice: String,
        /// Whether the retired definition was complete.
        complete: bool,
    },
}

impl RenderedSection {
    /// Source name, either kind.
    pub fn name(&self) -> &str {
        match self {
            Self::Active { name, .. } | Self::Retired { name, .. } => name,
        }
    }
    /// Placement order, either kind.
    pub fn order(&self) -> f64 {
        match self {
            Self::Active { order, .. } | Self::Retired { order, .. } => *order,
        }
    }
    /// Complete flag, either kind.
    pub fn complete(&self) -> bool {
        match self {
            Self::Active { complete, .. } | Self::Retired { complete, .. } => *complete,
        }
    }
}

impl fmt::Debug for RenderedSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active { name, order, text, replacement, complete } => f
                .debug_struct("Active")
                .field("name", name)
                .field("order", order)
                .field("text_len", &text.len())
                .field("replacement_len", &replacement.as_ref().map(String::len))
                .field("complete", complete)
                .finish(),
            Self::Retired { name, order, notice, complete } => f
                .debug_struct("Retired")
                .field("name", name)
                .field("order", order)
                .field("notice_len", &notice.len())
                .field("complete", complete)
                .finish(),
        }
    }
}

/// Per-section state recorded in a system message's source
/// (`admission.ts:43-60`); retired entries carry no order/content index.
#[derive(Clone, PartialEq)]
pub struct SectionState {
    /// Source name.
    pub name: String,
    /// Placement order (active only).
    pub order: Option<f64>,
    /// Whether the section is active or retired.
    pub retired: bool,
    /// Index of its text block in the message content (active only).
    pub content_index: Option<usize>,
    /// Indices of notice text blocks, when a notice was emitted.
    pub notice_index: Option<Vec<usize>>,
}

impl fmt::Debug for SectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SectionState")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("retired", &self.retired)
            .field("content_index", &self.content_index)
            .field("notice_index", &self.notice_index)
            .finish()
    }
}

/// One system message as parts: trimmed text blocks plus section states
/// (`admission.ts:27-41,142-146,172-176,190-193`). The host wraps these in
/// an LLM system message with source kind `system-prompt`.
#[derive(Clone, PartialEq, Default)]
pub struct SystemMessageParts {
    /// Trimmed text blocks; adapters own separators.
    pub content: Vec<String>,
    /// Attributed section states.
    pub sections: Vec<SectionState>,
    /// Source `reset` flag (whole-prompt replacement/rebuild).
    pub reset: bool,
    /// Source `complete` flag.
    pub complete: bool,
}

impl fmt::Debug for SystemMessageParts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemMessageParts")
            .field("content_lens", &self.content.iter().map(String::len).collect::<Vec<_>>())
            .field("sections", &self.sections.len())
            .field("reset", &self.reset)
            .field("complete", &self.complete)
            .finish()
    }
}

/// Operation bringing committed state to the captured contributions
/// (`admission.ts:23-25`).
#[derive(Clone, PartialEq)]
pub enum SystemAdmission {
    /// Append delta/replacement messages (possibly none).
    Append {
        /// Messages to append in order.
        messages: Vec<SystemMessageParts>,
    },
    /// Replace the system head with one rebuilt message.
    Rebuild {
        /// The rebuilt head message.
        message: SystemMessageParts,
    },
}

impl fmt::Debug for SystemAdmission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Append { messages } => f
                .debug_struct("Append")
                .field("messages", &messages.len())
                .finish(),
            Self::Rebuild { message } => f.debug_struct("Rebuild").field("message", message).finish(),
        }
    }
}

/// Capture rendered sections from a presentation for admission
/// (`index.ts:855-865`): interpolate unless literal, trim text/notices,
/// retired sections become notices. Distinctness is asserted as upstream.
pub fn render_sections_for_admission(
    presentation: &PromptPresentation,
) -> Result<Vec<RenderedSection>> {
    const LOC: &str = "harness-system-prompt::render_sections_for_admission (index.ts:855-865)";
    validate_presentation(presentation, LOC)?;
    let mut out = Vec::new();
    for section in &presentation.sections {
        let text = render_one(&section.name, "section", &section.text, section.interpolate, &presentation.variables)?;
        if section.retire == Some(true) {
            out.push(RenderedSection::Retired {
                name: section.name.clone(),
                order: section.order,
                notice: trim_js(&text).to_string(),
                complete: section.complete == Some(true),
            });
        } else {
            out.push(RenderedSection::Active {
                name: section.name.clone(),
                order: section.order,
                text: trim_js(&text).to_string(),
                replacement: section.replacement.as_deref().map(|r| trim_js(r).to_string()),
                complete: section.complete == Some(true),
            });
        }
    }
    assert_distinct_sections(&out)?;
    Ok(out)
}

/// Reject contributions that cannot be attributed to one named source
/// (`admission.ts:72-79`): nonempty, distinct names.
pub fn assert_distinct_sections(sections: &[RenderedSection]) -> Result<()> {
    const LOC: &str = "harness-system-prompt::assert_distinct_sections (admission.ts:72-79)";
    check_count("sections", sections.len(), MAX_SECTIONS, LOC)?;
    let mut names: Vec<&str> = Vec::new();
    for section in sections {
        let name = section.name();
        check_name(name, LOC)?;
        check_order(section.order(), "section", name, LOC)?;
        match section {
            RenderedSection::Active { text, replacement, .. } => {
                check_text(text, LOC)?;
                if let Some(replacement) = replacement {
                    check_text(replacement, LOC)?;
                }
            }
            RenderedSection::Retired { notice, .. } => check_text(notice, LOC)?,
        }
        if name.is_empty() {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::DuplicateSection,
                "assembled prompt section name nonempty",
                "empty section name",
                LOC,
                "name every assembled section after its source",
            ));
        }
        if names.contains(&name) {
            return Err(SystemPromptError::new(
                SystemPromptErrorCode::DuplicateSection,
                "distinct assembled prompt section names",
                format!("duplicate section \"{name}\""),
                LOC,
                "keep one effective definition per section name",
            ));
        }
        names.push(name);
    }
    Ok(())
}

fn validate_admissions_state(state: &SectionAdmissions, location: &'static str) -> Result<()> {
    check_count("sections", state.sections.len(), MAX_SECTIONS, location)?;
    for section in &state.sections {
        check_name(&section.name, location)?;
        check_text(&section.text, location)?;
        check_order(section.order, "section", &section.name, location)?;
    }
    Ok(())
}

/// Each contribution occupies one trimmed text block (`admission.ts:37-41`).
fn append_text(target: &mut SystemMessageParts, text: &str, total: &mut usize) -> Result<usize> {
    const LOC: &str = "harness-system-prompt::assemble_system_admission (admission.ts:37-41)";
    let trimmed = trim_js(text);
    *total = checked_output_total(*total, trimmed.len(), LOC)?;
    let index = target.content.len();
    target.content.push(trimmed.to_string());
    Ok(index)
}

fn append_section(
    target: &mut SystemMessageParts,
    name: &str,
    order: f64,
    text: &str,
    notice: Option<&str>,
    total: &mut usize,
) -> Result<()> {
    // Notice presence is decided pre-trim, as upstream (admission.ts:44).
    let notice_index = match notice {
        Some(notice) if !notice.is_empty() => Some(vec![append_text(target, notice, total)?]),
        _ => None,
    };
    let content_index = append_text(target, text, total)?;
    target.sections.push(SectionState {
        name: name.to_string(),
        order: Some(order),
        retired: false,
        content_index: Some(content_index),
        notice_index,
    });
    Ok(())
}

fn append_retirement(
    target: &mut SystemMessageParts,
    name: &str,
    notice: &str,
    total: &mut usize,
) -> Result<()> {
    let notice_index = vec![append_text(target, notice, total)?];
    target.sections.push(SectionState {
        name: name.to_string(),
        order: None,
        retired: true,
        content_index: None,
        notice_index: Some(notice_index),
    });
    Ok(())
}

/// Supersession notice for a whole-prompt replacement (`admission.ts:62-66`).
fn supersession(complete: bool, has_instructions: bool) -> &'static str {
    if !has_instructions {
        "From this point onward, none of the earlier system-prompt sections apply."
    } else if complete {
        "From this point onward, the following complete system prompt replaces all earlier system-prompt sections."
    } else {
        "From this point onward, the following system-prompt sections replace all earlier system-prompt sections."
    }
}

/// Whole-prompt replacement presentation (`admission.ts:153-177`).
fn replace_system_prompt(
    state: &SectionAdmissions,
    presentation: &[RenderedSection],
    contributions: &[RenderedSection],
) -> Result<SystemMessageParts> {
    let mut result = SystemMessageParts::default();
    let mut total = 0usize;
    let complete = presentation.iter().any(|s| s.complete());
    if !state.sections.is_empty() {
        let has_instructions = presentation.iter().any(|s| matches!(s, RenderedSection::Active { text, .. } if !text.is_empty()));
        append_text(&mut result, supersession(complete, has_instructions), &mut total)?;
    }
    for section in contributions {
        match section {
            RenderedSection::Retired { name, notice, .. } => {
                append_retirement(&mut result, name, notice, &mut total)?;
            }
            RenderedSection::Active { name, order, text, .. } => {
                if complete || !text.is_empty() {
                    append_section(&mut result, name, *order, text, None, &mut total)?;
                }
            }
        }
    }
    result.reset = true;
    result.complete = complete;
    Ok(result)
}

/// Rebuild only effective instructions (`admission.ts:180-194`).
fn rebuild_system_prompt(
    previous: &[CommittedSection],
    eligible: &[RenderedSection],
    complete: bool,
) -> Result<SystemMessageParts> {
    let mut result = SystemMessageParts::default();
    let mut total = 0usize;
    for section in eligible {
        let RenderedSection::Active { name, order, text, .. } = section else {
            continue;
        };
        if complete || !text.is_empty() || previous.iter().any(|p| p.name == *name) {
            append_section(&mut result, name, *order, text, None, &mut total)?;
        }
    }
    result.reset = true;
    result.complete = complete;
    Ok(result)
}

/// Compare captured contributions with committed state and produce append
/// deltas or one rebuilt head (`admission.ts:87-147`); no messages once the
/// same contributions are committed. Distinctness is asserted here as the
/// upstream caller does (`index.ts:865`).
pub fn assemble_system_admission(
    state: &SectionAdmissions,
    sections: &[RenderedSection],
) -> Result<SystemAdmission> {
    const LOC: &str = "harness-system-prompt::assemble_system_admission (admission.ts:87-147)";
    validate_admissions_state(state, LOC)?;
    assert_distinct_sections(sections)?;
    let previous = &state.sections;
    let committed = |name: &str| previous.iter().find(|p| p.name == name);
    // Retirements of never-committed sources are excluded (admission.ts:92).
    let eligible: Vec<RenderedSection> = sections
        .iter()
        .filter(|s| !matches!(s, RenderedSection::Retired { .. }) || committed(s.name()).is_some())
        .cloned()
        .collect();
    let complete = sections.iter().any(|s| s.complete());
    if state.needs_rebuild {
        return Ok(SystemAdmission::Rebuild {
            message: rebuild_system_prompt(previous, &eligible, complete)?,
        });
    }
    if complete != state.complete {
        return Ok(SystemAdmission::Append {
            messages: vec![replace_system_prompt(state, sections, &eligible)?],
        });
    }
    let mut updates: Vec<RenderedSection> = Vec::new();
    for section in &eligible {
        match section {
            RenderedSection::Retired { .. } => updates.push(section.clone()),
            RenderedSection::Active { name, order, text, .. } => match committed(name) {
                None => {
                    if complete || !text.is_empty() {
                        updates.push(section.clone());
                    }
                }
                Some(prior) => {
                    if prior.text != *text || prior.order != *order {
                        updates.push(section.clone());
                    }
                }
            },
        }
    }
    if updates.is_empty() {
        return Ok(SystemAdmission::Append { messages: Vec::new() });
    }
    if complete {
        return Ok(SystemAdmission::Append {
            messages: vec![replace_system_prompt(state, sections, &updates)?],
        });
    }
    let mut result = SystemMessageParts::default();
    let mut total = 0usize;
    for section in &updates {
        match section {
            RenderedSection::Retired { name, notice, .. } => {
                append_retirement(&mut result, name, notice, &mut total)?;
            }
            RenderedSection::Active { name, order, text, replacement, .. } => {
                let prior = committed(name);
                if prior.is_none() || prior.is_some_and(|p| p.text == *text) {
                    // New sections and order-only updates need no notice.
                    append_section(&mut result, name, *order, text, None, &mut total)?;
                    continue;
                }
                let notice = match replacement {
                    Some(replacement) => replacement.clone(),
                    None if text.is_empty() => default_retirement_notice(name),
                    None => format!("The following replaces the earlier instructions from {name}."),
                };
                append_section(&mut result, name, *order, text, Some(&notice), &mut total)?;
            }
        }
    }
    Ok(SystemAdmission::Append {
        messages: vec![result],
    })
}

/// One session-log event as projection-fold input (`projection.ts:38-64`).
/// Only the event kinds the fold distinguishes are modeled.
#[derive(Clone, PartialEq)]
pub enum ProjectionEvent {
    /// `compaction/summary`: pending rebuild until a reset lands.
    CompactionSummary,
    /// `system/message` with its content blocks and source section states;
    /// `source_sections: None` is a sectionless whole prompt/placeholder.
    SystemMessage {
        /// Message text blocks.
        content: Vec<String>,
        /// Source section states, when present.
        source_sections: Option<Vec<SectionState>>,
        /// Source `reset` flag.
        reset: bool,
        /// Source `complete` flag.
        complete: bool,
    },
    /// Any other event: state unchanged.
    Other,
}

impl fmt::Debug for ProjectionEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CompactionSummary => write!(f, "CompactionSummary"),
            Self::Other => write!(f, "Other"),
            Self::SystemMessage { content, source_sections, reset, complete } => f
                .debug_struct("SystemMessage")
                .field("content_lens", &content.iter().map(String::len).collect::<Vec<_>>())
                .field("source_sections", &source_sections.as_ref().map(Vec::len))
                .field("reset", reset)
                .field("complete", complete)
                .finish(),
        }
    }
}

/// Fold one event into committed section admissions (`projection.ts:38-64`).
/// Map semantics: replacing a name keeps its original position; retirement
/// deletes it. A missing/out-of-range active `contentIndex` (or missing
/// order) fails closed where upstream trusts session validation.
pub fn apply_section_admissions(
    state: &SectionAdmissions,
    event: &ProjectionEvent,
) -> Result<SectionAdmissions> {
    const LOC: &str = "harness-system-prompt::apply_section_admissions (projection.ts:38-64)";
    validate_admissions_state(state, LOC)?;
    match event {
        ProjectionEvent::CompactionSummary => {
            let mut next = state.clone();
            next.needs_rebuild = true;
            Ok(next)
        }
        ProjectionEvent::Other => Ok(state.clone()),
        ProjectionEvent::SystemMessage { content, source_sections, reset, complete } => {
            check_count("content_blocks", content.len(), MAX_SECTIONS.saturating_mul(2), LOC)?;
            for block in content {
                check_text(block, LOC)?;
            }
            let Some(source_sections) = source_sections else {
                // Whole prompts/placeholders without sections force a rebuild.
                return Ok(SectionAdmissions {
                    sections: Vec::new(),
                    complete: false,
                    needs_rebuild: true,
                });
            };
            check_count("sections", source_sections.len(), MAX_SECTIONS, LOC)?;
            if !reset && source_sections.is_empty() {
                return Ok(state.clone());
            }
            let mut sections: Vec<CommittedSection> =
                if *reset { Vec::new() } else { state.sections.clone() };
            for section in source_sections {
                check_name(&section.name, LOC)?;
                if section.retired {
                    sections.retain(|p| p.name != section.name);
                    continue;
                }
                let (Some(order), Some(index)) = (section.order, section.content_index) else {
                    return Err(SystemPromptError::new(
                        SystemPromptErrorCode::InvalidContentIndex,
                        "active section state with order and contentIndex",
                        format!("section name_len={} order_present={} content_index_present={}", section.name.len(), section.order.is_some(), section.content_index.is_some()),
                        LOC,
                        "record order and contentIndex for every active section",
                    ));
                };
                check_order(order, "section", &section.name, LOC)?;
                let Some(text) = content.get(index) else {
                    return Err(SystemPromptError::new(
                        SystemPromptErrorCode::InvalidContentIndex,
                        format!("contentIndex within {} content blocks", content.len()),
                        format!("contentIndex={index}"),
                        LOC,
                        "point contentIndex at the section's text block",
                    ));
                };
                let committed = CommittedSection {
                    name: section.name.clone(),
                    order,
                    text: text.clone(),
                };
                match sections.iter_mut().find(|p| p.name == section.name) {
                    Some(slot) => *slot = committed,
                    None => {
                        check_count("sections", sections.len().saturating_add(1), MAX_SECTIONS, LOC)?;
                        sections.push(committed);
                    }
                }
            }
            Ok(SectionAdmissions {
                sections,
                complete: *complete,
                // Only the reset that ends a rebuild is written while pending.
                needs_rebuild: if *reset { false } else { state.needs_rebuild },
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(name: &str, order: f64, text: &str) -> AssembledSection {
        AssembledSection {
            complete: None,
            replacement: None,
            retire: None,
            order,
            name: name.to_string(),
            text: text.to_string(),
            interpolate: None,
        }
    }

    fn active(name: &str, order: f64, text: &str) -> RenderedSection {
        RenderedSection::Active {
            name: name.to_string(),
            order,
            text: text.to_string(),
            replacement: None,
            complete: false,
        }
    }

    fn committed(name: &str, order: f64, text: &str) -> CommittedSection {
        CommittedSection {
            name: name.to_string(),
            order,
            text: text.to_string(),
        }
    }

    #[test]
    fn order_tables_match_upstream_and_sibling_crates() {
        assert_eq!(declared_caps().len(), 0);
        assert_eq!(SECTION_ORDERS.len(), 33);
        assert_eq!(CONTEXT_ORDERS.len(), 8);
        // Values already copied by sibling crates must agree.
        assert_eq!(section_order("BEHAVIOR_PROGRESS_UPDATES").unwrap(), 100);
        assert_eq!(section_order("TOOL_LSP").unwrap(), 2200);
        assert_eq!(section_order("HARNESS_SOURCE").unwrap(), 10_000);
        assert_eq!(section_order("WEB_SURFACE").unwrap(), 10_100);
        assert_eq!(section_order("DELIVERABLE_FILE_REFERENCES").unwrap(), 9000);
        assert_eq!(context_order("WORKING_DIRECTORY").unwrap(), 100);
        assert_eq!(context_order("HARNESS_SOURCE").unwrap(), 200);
        assert_eq!(context_order("WEB_SURFACE").unwrap(), 210);
        assert_eq!(section_order("HARNESS_IDENTITY").unwrap(), -1000);
        assert_eq!(section_order("DEPLOYMENT_PERSONA_SUFFIX").unwrap(), 10_200);
        assert_eq!(
            section_order("NOPE").unwrap_err().code,
            SystemPromptErrorCode::UnknownOrderName
        );
        assert!(context_order("").is_err());
        assert_eq!(PROJECTION_KEY, "systemSections");
        assert_eq!(STATE_VERSION, 4);
    }

    #[test]
    fn builtin_sections_follow_config_defaults() {
        let config = SystemPromptConfig::default();
        let sections = config.builtin_sections();
        assert_eq!(sections[0].name, HARNESS_IDENTITY_SECTION);
        assert_eq!(sections[0].order, -1000.0);
        assert_eq!(sections[0].text, HARNESS_IDENTITY_TEXT);
        assert_eq!(sections[1].name, PERSONA_PREFIX_SECTION);
        assert_eq!(sections[2].order, 10_200.0);
        let off = SystemPromptConfig {
            include_harness_identity: false,
            persona_prefix: "  persona  ".to_string(),
            ..config
        };
        let presentation = PromptPresentation {
            sections: off.builtin_sections(),
            ..Default::default()
        };
        assert_eq!(render_prompt(&presentation).unwrap(), "persona");
    }

    #[test]
    fn interpolation_strictness_and_literal_braces() {
        let vars = vec![
            ("dir".to_string(), Some("/tmp/你好".to_string())),
            ("empty".to_string(), None),
        ];
        assert_eq!(
            interpolate_prompt_text("s", "section", "in {{dir}}!", &vars).unwrap(),
            "in /tmp/你好!"
        );
        // Lone {{ without later }} is literal prose; values not rescanned.
        assert_eq!(
            interpolate_prompt_text("s", "section", "a {{ b", &vars).unwrap(),
            "a {{ b"
        );
        let nested = vec![("dir".to_string(), Some("{{empty}}".to_string()))];
        assert_eq!(
            interpolate_prompt_text("s", "section", "{{dir}}", &nested).unwrap(),
            "{{empty}}"
        );
        for (text, code) in [
            ("{{}}", SystemPromptErrorCode::MalformedVariableRef),
            ("{{ Dir }}", SystemPromptErrorCode::MalformedVariableRef),
            ("{{a{b}}}", SystemPromptErrorCode::MalformedVariableRef),
            ("{{unknown}}", SystemPromptErrorCode::UnknownVariable),
            ("{{empty}}", SystemPromptErrorCode::UndefinedVariable),
        ] {
            assert_eq!(
                interpolate_prompt_text("s", "section", text, &vars).unwrap_err().code,
                code,
                "{text}"
            );
        }
        assert!(is_valid_variable_name("a1_b"));
        assert!(!is_valid_variable_name("1a"));
        assert!(!is_valid_variable_name(""));
        assert!(!is_valid_variable_name("你好"));
    }

    #[test]
    fn render_prompt_and_context_snapshot() {
        let mut literal = section("lit", 2.0, "  {{not_a_var}}  ");
        literal.interpolate = Some(false);
        let mut retired = section("old", 3.0, "gone");
        retired.retire = Some(true);
        let presentation = PromptPresentation {
            sections: vec![
                section("a", 1.0, "  Hello {{who}}  "),
                literal,
                retired,
                section("blank", 4.0, "   "),
            ],
            contexts: vec![
                AssembledContext {
                    name: "cwd".to_string(),
                    text: "dir {{who}}".to_string(),
                    interpolate: None,
                },
                AssembledContext {
                    name: "none".to_string(),
                    text: String::new(),
                    interpolate: None,
                },
            ],
            variables: vec![("who".to_string(), Some("世界".to_string()))],
        };
        assert_eq!(
            render_prompt(&presentation).unwrap(),
            "Hello 世界\n\n{{not_a_var}}"
        );
        assert_eq!(
            render_context_snapshot(&presentation).unwrap(),
            format!("{CONTEXT_SNAPSHOT_HEADER}\n\ndir 世界")
        );
        assert_eq!(render_prompt(&PromptPresentation::default()).unwrap(), "");
        assert_eq!(join_context_sections(&[]).unwrap(), "");
    }

    #[test]
    fn sorting_uses_order_then_code_unit_name() {
        let mut sections = vec![
            section("b", 100.0, ""),
            section("a", 100.0, ""),
            section("z", -1.0, ""),
            // Astral U+10000 (surrogates D800..) sorts before U+E000 in
            // UTF-16 code units, unlike Rust str order.
            section("\u{e000}", 200.0, ""),
            section("\u{10000}", 200.0, ""),
        ];
        sort_sections(&mut sections).unwrap();
        let names: Vec<&str> = sections.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["z", "a", "b", "\u{10000}", "\u{e000}"]);
        let bad = vec![section("x", f64::NAN, "")];
        let mut bad = bad;
        assert_eq!(
            sort_sections(&mut bad).unwrap_err().code,
            SystemPromptErrorCode::NonFiniteOrder
        );
    }

    #[test]
    fn context_selection_suppression_and_required() {
        let ctx = |name: &str, order: f64, required: bool| PromptContext {
            name: name.to_string(),
            order,
            text: name.to_string(),
            interpolate: None,
            required: Some(required),
        };
        let contexts = vec![ctx("b", 200.0, false), ctx("a", 100.0, true)];
        let all = select_contexts(&contexts, false).unwrap();
        assert_eq!(all[0].name, "a");
        let suppressed = select_contexts(&contexts, true).unwrap();
        assert_eq!(suppressed.len(), 1);
        assert_eq!(suppressed[0].name, "a");
    }

    #[test]
    fn tool_order_validation_and_application() {
        let tools = vec!["grep".to_string(), "bash".to_string(), "read".to_string()];
        assert_eq!(
            order_tools(&tools, None, &tools).unwrap(),
            ["bash", "grep", "read"]
        );
        let order = vec![
            "read".to_string(),
            TOOL_ORDER_REST.to_string(),
            "bash".to_string(),
        ];
        assert_eq!(
            order_tools(&tools, Some(&order), &tools).unwrap(),
            ["read", "grep", "bash"]
        );
        // Known but absent listed tools are skipped.
        let mut known = tools.clone();
        known.push("absent".to_string());
        let order2 = vec!["absent".to_string(), TOOL_ORDER_REST.to_string()];
        assert_eq!(
            order_tools(&tools, Some(&order2), &known).unwrap(),
            ["bash", "grep", "read"]
        );
        assert_eq!(
            validate_tool_order(Some(&["bash".to_string()])).unwrap_err().code,
            SystemPromptErrorCode::InvalidToolOrder
        );
        let dup = vec![
            "bash".to_string(),
            "bash".to_string(),
            TOOL_ORDER_REST.to_string(),
        ];
        assert!(validate_tool_order(Some(&dup)).is_err());
        let unknown = vec!["nope".to_string(), TOOL_ORDER_REST.to_string()];
        assert_eq!(
            order_tools(&tools, Some(&unknown), &tools).unwrap_err().code,
            SystemPromptErrorCode::UnknownTool
        );
        assert!(order_tools(&[TOOL_ORDER_REST.to_string()], None, &[]).is_err());
    }

    #[test]
    fn registration_validation() {
        let mut s = PromptSection {
            name: "p".to_string(),
            order: 1.0,
            text: "x".to_string(),
            interpolate: None,
            complete: None,
            replacement: None,
            retirement: Some("  ".to_string()),
        };
        assert_eq!(
            validate_prompt_section(&s).unwrap_err().code,
            SystemPromptErrorCode::EmptyRetirement
        );
        s.retirement = Some("bye".to_string());
        validate_prompt_section(&s).unwrap();
        s.order = f64::INFINITY;
        assert!(validate_prompt_section(&s).is_err());
        assert!(validate_variable_name("Bad").is_err());
        // Multiple complete sections fail; one is returned.
        let mut c1 = section("c1", 0.0, "x");
        c1.complete = Some(true);
        let mut c2 = section("c2", 1.0, "y");
        c2.complete = Some(true);
        assert_eq!(
            single_complete_section(&[c1.clone(), c2]).unwrap_err().code,
            SystemPromptErrorCode::MultipleCompleteSections
        );
        assert_eq!(single_complete_section(&[c1]).unwrap().unwrap().name, "c1");
    }

    #[test]
    fn admission_delta_notices_and_noop() {
        let state = SectionAdmissions {
            sections: vec![committed("a", 1.0, "old"), committed("b", 2.0, "keep")],
            complete: false,
            needs_rebuild: false,
        };
        // Unchanged: no messages.
        let same = vec![active("a", 1.0, "old"), active("b", 2.0, "keep")];
        assert_eq!(
            assemble_system_admission(&state, &same).unwrap(),
            SystemAdmission::Append { messages: Vec::new() }
        );
        // Changed text gets the default replacement notice first.
        let changed = vec![active("a", 1.0, "new"), active("b", 2.0, "keep")];
        let SystemAdmission::Append { messages } =
            assemble_system_admission(&state, &changed).unwrap()
        else {
            panic!("expected append");
        };
        assert_eq!(messages.len(), 1);
        assert_eq!(
            messages[0].content,
            ["The following replaces the earlier instructions from a.", "new"]
        );
        assert_eq!(messages[0].sections[0].notice_index, Some(vec![0]));
        assert_eq!(messages[0].sections[0].content_index, Some(1));
        // Withdrawn text (empty) uses the no-longer-apply notice.
        let withdrawn = vec![active("a", 1.0, ""), active("b", 2.0, "keep")];
        let SystemAdmission::Append { messages } =
            assemble_system_admission(&state, &withdrawn).unwrap()
        else {
            panic!("expected append");
        };
        assert_eq!(messages[0].content[0], default_retirement_notice("a"));
        // Order-only update: no notice.
        let reordered = vec![active("a", 5.0, "old"), active("b", 2.0, "keep")];
        let SystemAdmission::Append { messages } =
            assemble_system_admission(&state, &reordered).unwrap()
        else {
            panic!("expected append");
        };
        assert_eq!(messages[0].content, ["old"]);
        assert_eq!(messages[0].sections[0].notice_index, None);
    }

    #[test]
    fn admission_retirement_and_uncommitted_exclusion() {
        let state = SectionAdmissions {
            sections: vec![committed("a", 1.0, "old")],
            complete: false,
            needs_rebuild: false,
        };
        let retired = RenderedSection::Retired {
            name: "a".to_string(),
            order: 1.0,
            notice: "a is gone".to_string(),
            complete: false,
        };
        let ghost = RenderedSection::Retired {
            name: "ghost".to_string(),
            order: 9.0,
            notice: "never admitted".to_string(),
            complete: false,
        };
        let SystemAdmission::Append { messages } =
            assemble_system_admission(&state, &[retired, ghost]).unwrap()
        else {
            panic!("expected append");
        };
        assert_eq!(messages[0].content, ["a is gone"]);
        assert!(messages[0].sections[0].retired);
        // Duplicate / empty names rejected.
        assert!(assert_distinct_sections(&[active("a", 0.0, "x"), active("a", 1.0, "y")]).is_err());
        assert!(assert_distinct_sections(&[active("", 0.0, "x")]).is_err());
    }

    #[test]
    fn admission_complete_toggle_and_rebuild() {
        let state = SectionAdmissions {
            sections: vec![committed("a", 1.0, "old")],
            complete: false,
            needs_rebuild: false,
        };
        let mut whole = active("whole", 0.0, "entire prompt");
        if let RenderedSection::Active { complete, .. } = &mut whole {
            *complete = true;
        }
        let SystemAdmission::Append { messages } =
            assemble_system_admission(&state, &[whole]).unwrap()
        else {
            panic!("expected append");
        };
        assert!(messages[0].reset && messages[0].complete);
        assert_eq!(
            messages[0].content,
            [
                "From this point onward, the following complete system prompt replaces all earlier system-prompt sections.",
                "entire prompt"
            ]
        );
        // needs_rebuild: only effective instructions, no supersession notice.
        let rebuilding = SectionAdmissions {
            needs_rebuild: true,
            ..state.clone()
        };
        let SystemAdmission::Rebuild { message } =
            assemble_system_admission(&rebuilding, &[active("a", 1.0, "old"), active("new-empty", 2.0, "")])
                .unwrap()
        else {
            panic!("expected rebuild");
        };
        assert!(message.reset && !message.complete);
        assert_eq!(message.content, ["old"]);
    }

    #[test]
    fn projection_fold_lifecycle() {
        let empty = SectionAdmissions::empty();
        let msg = |content: Vec<&str>, sections: Option<Vec<SectionState>>, reset: bool| {
            ProjectionEvent::SystemMessage {
                content: content.into_iter().map(str::to_string).collect(),
                source_sections: sections,
                reset,
                complete: false,
            }
        };
        let state_of = |name: &str, order: f64, idx: usize| SectionState {
            name: name.to_string(),
            order: Some(order),
            retired: false,
            content_index: Some(idx),
            notice_index: None,
        };
        let s1 = apply_section_admissions(
            &empty,
            &msg(vec!["A", "B"], Some(vec![state_of("a", 1.0, 0), state_of("b", 2.0, 1)]), false),
        )
        .unwrap();
        assert_eq!(s1.sections.len(), 2);
        // Replacement keeps Map position; retirement deletes.
        let mut retired_b = state_of("b", 2.0, 0);
        retired_b.retired = true;
        retired_b.order = None;
        retired_b.content_index = None;
        let s2 = apply_section_admissions(
            &s1,
            &msg(vec!["A2"], Some(vec![state_of("a", 1.0, 0), retired_b]), false),
        )
        .unwrap();
        assert_eq!(s2.sections, vec![committed("a", 1.0, "A2")]);
        // Compaction pends rebuild; sectionless message clears + pends.
        let s3 = apply_section_admissions(&s2, &ProjectionEvent::CompactionSummary).unwrap();
        assert!(s3.needs_rebuild && s3.sections.len() == 1);
        let s4 = apply_section_admissions(&s3, &msg(vec!["whole"], None, false)).unwrap();
        assert!(s4.needs_rebuild && s4.sections.is_empty());
        // Reset ends the rebuild; empty non-reset is a no-op; other events too.
        let s5 = apply_section_admissions(
            &s4,
            &msg(vec!["A"], Some(vec![state_of("a", 1.0, 0)]), true),
        )
        .unwrap();
        assert!(!s5.needs_rebuild);
        assert_eq!(
            apply_section_admissions(&s5, &msg(vec![], Some(vec![]), false)).unwrap(),
            s5
        );
        assert_eq!(
            apply_section_admissions(&s5, &ProjectionEvent::Other).unwrap(),
            s5
        );
        // Out-of-range contentIndex fails closed.
        assert_eq!(
            apply_section_admissions(&empty, &msg(vec!["A"], Some(vec![state_of("a", 1.0, 7)]), false))
                .unwrap_err()
                .code,
            SystemPromptErrorCode::InvalidContentIndex
        );
    }

    #[test]
    fn render_for_admission_trims_and_attributes() {
        let mut retiring = section("old", 2.0, "  bye {{who}} ");
        retiring.retire = Some(true);
        let presentation = PromptPresentation {
            sections: vec![section("a", 1.0, " hi "), retiring],
            variables: vec![("who".to_string(), Some("你".to_string()))],
            ..Default::default()
        };
        let rendered = render_sections_for_admission(&presentation).unwrap();
        assert_eq!(rendered[0], active("a", 1.0, "hi"));
        assert!(matches!(&rendered[1], RenderedSection::Retired { notice, .. } if notice == "bye 你"));
    }

    #[test]
    fn caps_overflow_and_debug_redaction() {
        // Oversize text, too many sections, huge variable expansion.
        let huge = "x".repeat(MAX_TEXT_BYTES + 1);
        assert_eq!(
            interpolate_prompt_text("s", "section", &huge, &[]).unwrap_err().code,
            SystemPromptErrorCode::LimitExceeded
        );
        let many: Vec<AssembledSection> = (0..=MAX_SECTIONS)
            .map(|i| section(&format!("s{i}"), 0.0, "x"))
            .collect();
        let presentation = PromptPresentation {
            sections: many,
            ..Default::default()
        };
        assert!(render_prompt(&presentation).is_err());
        // Expansion past the output cap fails instead of allocating unbounded.
        let big_value = "y".repeat(MAX_TEXT_BYTES);
        let vars = vec![("v".to_string(), Some(big_value))];
        let refs = "{{v}}".repeat(8);
        assert!(interpolate_prompt_text("s", "section", &refs, &vars).is_err());
        // Debug never carries prompt text.
        let secret = section("s", 0.0, "top-secret-prompt");
        assert!(!format!("{secret:?}").contains("top-secret"));
        let presentation = PromptPresentation {
            sections: vec![secret],
            ..Default::default()
        };
        assert!(!format!("{presentation:?}").contains("top-secret"));
        let err = interpolate_prompt_text("s", "section", "{{nope}}", &[]).unwrap_err();
        assert_eq!(err.code.as_str(), "UNKNOWN_VARIABLE");
        assert_eq!(
            SystemPromptErrorCode::parse("UNKNOWN_VARIABLE"),
            Some(SystemPromptErrorCode::UnknownVariable)
        );
        assert_eq!(SystemPromptErrorCode::parse("bogus"), None);
        // Empty inputs are fine everywhere.
        assert_eq!(assemble_system_admission(&SectionAdmissions::empty(), &[]).unwrap(),
            SystemAdmission::Append { messages: Vec::new() });
    }
}
