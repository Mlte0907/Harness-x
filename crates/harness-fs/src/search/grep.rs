//! Model-facing `grep` tool: argument & `include` validation, plain-argv `rg --json`
//! construction, strict NDJSON record parsing, per-file grouping/formatting, and
//! call/result presentation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:23-53`
//!     (`GREP_MAX_MATCHES`, `GREP_MAX_LINE_BYTES`, `GrepToolCaps`, `GrepInput`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:68-119`
//!     (`validateInclude`, `parseGrepArgs`, `buildGrepCommand`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:125-179`
//!     (`malformedRecord`, `parseRecord`, `parseGrepMatches`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:182-241`
//!     (`matchNoun`, `formatGrepMatches`, `formatGrepOutput`, `formatRetainedGrep`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:250-311`
//!     (`presentGrepCall`, `presentGrepResult`, guidance, description, parameter schema)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]`, Invariant #2)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured `SearchError` on malformed
//!     `rg --json` records)

use std::collections::HashMap;

use harness_core::{ToolErrorInfo, ToolFailure};

use crate::search::core::{
    GrepMatch, RetainedItems, SearchError, SearchErrorCode, SpillRef, RAW_OUTPUT_MAX_BYTES,
    SEARCH_GRACE_MS, SEARCH_META_MAX_BYTES, SEARCH_STDERR_MAX_BYTES, SEARCH_TIMEOUT_MS,
};
use crate::search::json::parse_json;
use crate::search::presentation::{
    search_view_from_json, GenericCallView, SearchMeta, SearchResultView,
};
use crate::tools::json_escape;

/// Default cap on flat matches retained inline by one `grep` call
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:24`).
pub const GREP_MAX_MATCHES: usize = 250;

/// Default cap in bytes on one matched-line preview (UTF-8 boundary safe)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:30`).
pub const GREP_MAX_LINE_BYTES: usize = 2000;

/// System-prompt guidance ordering key (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:296`).
pub const GREP_GUIDANCE_ORDER: &str = "TOOL_GREP";

/// System-prompt guidance text (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:297`).
pub const GREP_GUIDANCE: &str = "Use the grep tool — not shell grep or rg — to search file contents. Use read on a matched file when you need surrounding context.";

/// System-prompt retirement notice (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:298`).
pub const GREP_GUIDANCE_RETIREMENT: &str =
    "The grep tool is no longer available. Its guidance no longer applies.";

/// JSON parameter schema descriptor matching `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:302-306`.
pub const GREP_PARAMETERS_SCHEMA: &str = r#"{"type":"object","properties":{"pattern":{"type":"string","description":"Regular expression to search for (ripgrep syntax)."},"path":{"type":"string","description":"File or directory to search. Defaults to the session workspace; a relative path resolves against it."},"include":{"type":"string","description":"One glob filter for which files to search (e.g. \"*.ts\", \"*.{js,jsx}\"). Not a list; negation is not supported."}},"required":["pattern"]}"#;

/// Resolved `grep` tool caps (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:33-47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrepToolCaps {
    /// Max flat matches retained inline.
    pub max_matches: usize,
    /// Max bytes retained per matched-line preview.
    pub max_line_bytes: usize,
    /// Max bytes of serialized `presentationMeta`.
    pub max_meta_bytes: usize,
    /// Cap on complete raw `rg` stdout parsed in memory.
    pub raw_output_max_bytes: usize,
    /// Terminate-escalation grace period (ms).
    pub grace_ms: u64,
    /// Cap on retained stderr diagnostic tail (bytes).
    pub stderr_max_bytes: usize,
    /// Cooperative tool-call timeout budget (ms).
    pub timeout_ms: u64,
}

impl Default for GrepToolCaps {
    fn default() -> Self {
        Self {
            max_matches: GREP_MAX_MATCHES,
            max_line_bytes: GREP_MAX_LINE_BYTES,
            max_meta_bytes: SEARCH_META_MAX_BYTES,
            raw_output_max_bytes: RAW_OUTPUT_MAX_BYTES,
            grace_ms: SEARCH_GRACE_MS,
            stderr_max_bytes: SEARCH_STDERR_MAX_BYTES,
            timeout_ms: SEARCH_TIMEOUT_MS,
        }
    }
}

/// Validated `grep` arguments (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:50-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepInput {
    pub pattern: String,
    pub path: Option<String>,
    pub include: Option<String>,
}

/// Structured outcome returned by [`crate::search::execute_grep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepToolOutcome {
    pub matches: Vec<GrepMatch>,
    pub incomplete: Option<String>,
    pub rendered: String,
    pub meta: SearchMeta,
}

impl GrepToolOutcome {
    /// Serialize canonical value + presentation metadata to pure-`std` JSON.
    pub fn to_value_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"matches\":[");
        for (i, m) in self.matches.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"path\":");
            out.push_str(&json_escape(&m.path));
            out.push_str(",\"lineNumber\":");
            out.push_str(&m.line_number.to_string());
            out.push_str(",\"line\":");
            out.push_str(&json_escape(&m.line));
            out.push('}');
        }
        out.push(']');
        if let Some(ref incomplete) = self.incomplete {
            out.push_str(",\"incomplete\":");
            out.push_str(&json_escape(incomplete));
        }
        out.push_str(",\"meta\":");
        out.push_str(&self.meta.to_json());
        out.push('}');
        out
    }
}

/// Model-facing tool description matching `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:300-301`.
pub fn grep_description(caps: &GrepToolCaps) -> String {
    format!(
        "Search file contents with a ripgrep regular expression. Returns matching lines with line numbers, grouped by file. \
Returns up to {} matches; a larger result reports where the complete match list was saved.",
        caps.max_matches
    )
}

fn grep_args_error(message: &str) -> ToolFailure {
    ToolFailure::with_info(
        message.to_owned(),
        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
    )
}

/// Reject an `include` that is not ONE positive glob filter: blank strings, negated
/// patterns (`!…`), and comma-separated lists outside `{...}` brace alternation
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:68-79`).
pub fn validate_include(include: &str) -> Result<(), ToolFailure> {
    if include.trim().is_empty() {
        return Err(grep_args_error("include must be a non-empty glob when given"));
    }
    if include.starts_with('!') {
        return Err(grep_args_error(
            "include must be a positive glob filter; negated patterns (\"!…\") are not supported",
        ));
    }
    let mut brace_depth: usize = 0;
    for ch in include.chars() {
        match ch {
            '{' => brace_depth += 1,
            '}' => brace_depth = brace_depth.saturating_sub(1),
            ',' if brace_depth == 0 => {
                return Err(grep_args_error(
                    "include must be one glob, not a comma-separated list (use {a,b} alternation instead)",
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Validate `grep` arguments (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:91-100`).
///
/// Whitespace-only `pattern` is allowed (valid regex); exact empty `include` is treated as omitted.
pub fn parse_grep_args(
    pattern: &str,
    path: Option<&str>,
    include: Option<&str>,
) -> Result<GrepInput, ToolFailure> {
    if pattern.is_empty() {
        return Err(grep_args_error("pattern must be a non-empty string"));
    }
    if let Some(p) = path {
        if p.trim().is_empty() {
            return Err(grep_args_error(
                "path must be a non-empty string when given",
            ));
        }
    }
    let include = match include {
        Some("") | None => None,
        Some(inc) => {
            validate_include(inc)?;
            Some(inc.to_owned())
        }
    };
    Ok(GrepInput {
        pattern: pattern.to_owned(),
        path: path.map(str::to_owned),
        include,
    })
}

/// Build the fixed line-oriented `rg --json` plain argv vector (no shell, no quoting)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:114-119`).
pub fn build_grep_command(input: &GrepInput) -> Vec<String> {
    let mut parts = vec!["--json".to_owned(), format!("--regexp={}", input.pattern)];
    if let Some(ref include) = input.include {
        parts.push(format!("--glob={include}"));
    }
    if let Some(ref path) = input.path {
        parts.push("--".to_owned());
        parts.push(path.clone());
    }
    parts
}

fn malformed_record(detail: &str, cause: Option<String>) -> SearchError {
    let err = SearchError::new(
        SearchErrorCode::SearchFailed,
        format!("grep received malformed ripgrep --json output ({detail})"),
        "valid ripgrep --json NDJSON object stream",
        detail.to_owned(),
        "harness-fs::search::grep::parse_record (dsh tool-fs-search/src/grep.ts:125-161)",
        "verify the configured rg binary supports --json output and was not wrapped",
    );
    match cause {
        Some(c) => err.with_cause(c),
        None => err,
    }
}

fn strip_line_ending(text: &str) -> String {
    let without_lf = text.strip_suffix('\n').unwrap_or(text);
    let without_crlf = without_lf.strip_suffix('\r').unwrap_or(without_lf);
    without_crlf.to_owned()
}

/// Parse one `rg --json` NDJSON line into a [`GrepMatch`], or `Ok(None)` for non-match
/// framing records (`begin`/`end`/`context`/`summary`)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:135-161`).
fn parse_record(line: &str) -> Result<Option<GrepMatch>, SearchError> {
    let parsed = parse_json(line).map_err(|e| malformed_record("a line is not JSON", Some(e)))?;
    let Some(record) = parsed.as_object() else {
        return Err(malformed_record("a record is not an object", None));
    };
    if record.get("type").and_then(|v| v.as_str()) != Some("match") {
        return Ok(None);
    }
    let Some(data) = record.get("data").and_then(|v| v.as_object()) else {
        return Err(malformed_record("a match record has no data", None));
    };
    let Some(path_text) = data
        .get("path")
        .and_then(|v| v.as_object())
        .and_then(|p| p.get("text"))
        .and_then(|t| t.as_str())
    else {
        return Err(malformed_record("a match record has no path text", None));
    };
    let Some(line_number) = data.get("line_number").and_then(|v| v.as_usize()) else {
        return Err(malformed_record("a match record has no line number", None));
    };
    let Some(lines) = data.get("lines").and_then(|v| v.as_object()) else {
        return Err(malformed_record("a match record has no line content", None));
    };
    if let Some(text) = lines.get("text").and_then(|v| v.as_str()) {
        return Ok(Some(GrepMatch {
            path: path_text.to_owned(),
            line_number,
            line: strip_line_ending(text),
        }));
    }
    if lines.get("bytes").and_then(|v| v.as_str()).is_some() {
        return Ok(Some(GrepMatch {
            path: path_text.to_owned(),
            line_number,
            line: "(line is not valid UTF-8)".to_owned(),
        }));
    }
    Err(malformed_record(
        "a match record has neither line text nor bytes",
        None,
    ))
}

/// Parse complete `rg --json` stdout into flat matches in output order
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:170-179`).
pub fn parse_grep_matches(stdout: &str) -> Result<Vec<GrepMatch>, SearchError> {
    let mut matches = Vec::new();
    for line in stdout.split('\n') {
        if line.is_empty() {
            continue;
        }
        if let Some(m) = parse_record(line)? {
            matches.push(m);
        }
    }
    Ok(matches)
}

pub(crate) fn match_noun(count: usize) -> &'static str {
    if count == 1 {
        "match"
    } else {
        "matches"
    }
}

/// Group flat matches by file (first-seen order) into the model-facing body
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:194-206`).
pub fn format_grep_matches(matches: &[GrepMatch]) -> String {
    let mut index_by_path: HashMap<&str, usize> = HashMap::new();
    let mut groups: Vec<(&str, Vec<&GrepMatch>)> = Vec::new();
    for m in matches {
        if let Some(&idx) = index_by_path.get(m.path.as_str()) {
            groups[idx].1.push(m);
        } else {
            let idx = groups.len();
            index_by_path.insert(m.path.as_str(), idx);
            groups.push((m.path.as_str(), vec![m]));
        }
    }
    let sections: Vec<String> = groups
        .into_iter()
        .map(|(path, group)| {
            let rows: Vec<String> = group
                .into_iter()
                .map(|m| format!("Line {}: {}", m.line_number, m.line))
                .collect();
            format!("{path}\n{}", rows.join("\n"))
        })
        .collect();
    sections.join("\n\n")
}

/// Format the model-facing `grep` result with header, grouped matches, and optional
/// truncation/recovery footer (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:219-231`).
pub fn format_grep_output(
    retained: &RetainedItems<GrepMatch>,
    spill_ref: Option<&SpillRef>,
) -> String {
    let header = if retained.truncated {
        format!("Found {} of {} matches", retained.kept, retained.seen)
    } else {
        format!("Found {} {}", retained.seen, match_noun(retained.seen))
    };
    let body = format_grep_matches(&retained.items);
    if !retained.truncated {
        return format!("{header}\n\n{body}");
    }
    let recovery = match spill_ref {
        Some(r) => format!(
            "Full grep result stored at: {}. {}",
            r.locator, r.retrieval_hint
        ),
        None => {
            "The complete result could not be saved; narrow pattern, path, or include to see more."
                .to_owned()
        }
    };
    format!("{header}\n\n{body}\n\n({recovery})")
}

/// Format an already-retained `grep` result, returning `"No matches found"` when empty
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:234-237`).
pub fn format_retained_grep(
    retained: &RetainedItems<GrepMatch>,
    spill_ref: Option<&SpillRef>,
) -> String {
    if retained.seen == 0 {
        return "No matches found".to_owned();
    }
    format_grep_output(retained, spill_ref)
}

/// Pending-call presentation for `grep`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:252-256`).
pub fn present_grep_call(
    pattern: &str,
    path: Option<&str>,
    include: Option<&str>,
) -> GenericCallView {
    let where_clause = match path {
        Some(p) => format!(" in {p}"),
        None => String::new(),
    };
    let filter = match include {
        Some(inc) if !inc.is_empty() => format!(" ({inc})"),
        _ => String::new(),
    };
    GenericCallView {
        card: "generic",
        title: format!("Grep {pattern}{where_clause}{filter}"),
        kind: "search",
        raw_input: pattern.to_owned(),
    }
}

/// Completed-call presentation for `grep` from opaque serialized `meta`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:269-277`).
pub fn present_grep_result(is_error: bool, meta_json: Option<&str>) -> Option<SearchResultView> {
    if is_error {
        return None;
    }
    let view = search_view_from_json(meta_json?)?;
    match view {
        SearchResultView::Matches { .. } => Some(view),
        SearchResultView::Paths { .. } => None,
    }
}
