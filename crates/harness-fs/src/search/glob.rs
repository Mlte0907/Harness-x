//! Model-facing `glob` tool: argument validation, plain-argv `rg --files` construction
//! with VCS exclusions and safe directory-prefix pruning, cross-top-level sampling,
//! output formatting, and call/result presentation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:24-61`
//!     (`GLOB_MAX_RESULTS`, `GLOB_VCS_EXCLUDES`, `GlobToolCaps`, `GlobInput`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:78-133`
//!     (`parseGlobArgs`, `buildGlobCommand`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:139-279`
//!     (`GlobSample`, `sampleAcrossTopLevel`, `formatGlobOutput`, `renderGlobPaths`,
//!     `globCardPage`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:285-336`
//!     (`presentGlobCall`, `presentGlobResult`, guidance, description, parameter schema)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]`, Invariant #2)

use std::collections::{HashMap, HashSet};
use std::path::MAIN_SEPARATOR;

use harness_core::{ToolErrorInfo, ToolFailure};

use crate::search::core::{
    SpillRef, RAW_OUTPUT_MAX_BYTES, SEARCH_GRACE_MS, SEARCH_META_MAX_BYTES,
    SEARCH_STDERR_MAX_BYTES, SEARCH_TIMEOUT_MS,
};
use crate::search::presentation::{
    search_view_from_json, GenericCallView, SearchMeta, SearchResultView,
};
use crate::tools::json_escape;

/// Default cap on paths retained inline by one `glob` call
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:25`).
pub const GLOB_MAX_RESULTS: usize = 100;

/// VCS metadata directory names always excluded from `glob` discovery listings
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:36`).
pub const GLOB_VCS_EXCLUDES: [&str; 6] = [".git", ".svn", ".hg", ".bzr", ".jj", ".sl"];

/// System-prompt guidance ordering key (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:321`).
pub const GLOB_GUIDANCE_ORDER: &str = "TOOL_GLOB";

/// System-prompt guidance text (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:322`).
pub const GLOB_GUIDANCE: &str =
    "Use the glob tool — not shell find — to discover files by path pattern.";

/// System-prompt retirement notice (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:323`).
pub const GLOB_GUIDANCE_RETIREMENT: &str =
    "The glob tool is no longer available. Its guidance no longer applies.";

/// JSON parameter schema descriptor matching `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:328-336`.
pub const GLOB_PARAMETERS_SCHEMA: &str = r#"{"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern to match file paths against (e.g. \"**/*.ts\", \"src/**/*.test.js\"). A pattern with no \"/\" matches the basename at any depth, so \"*\" and \"*.ts\" both search the whole tree; include a separator to anchor the depth."},"path":{"type":"string","description":"Directory to search in. Defaults to the session workspace; a relative path resolves against it."}},"required":["pattern"]}"#;

/// Maximum added argv bytes for literal directory-prefix pruning (`glob.ts:112`).
const DIRECTORY_PRUNING_ARGV_BUDGET_BYTES: usize = 8 * 1024;

/// Resolved `glob` tool caps (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:39-54`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobToolCaps {
    /// Whether over-cap pages are sampled across top-level entries instead of taking mtime head.
    pub sample_over_cap_glob_results: bool,
    /// Max paths retained inline.
    pub max_results: usize,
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

impl GlobToolCaps {
    /// Construct defaults with an explicit `sample_over_cap_glob_results` choice.
    pub const fn new(sample_over_cap_glob_results: bool) -> Self {
        Self {
            sample_over_cap_glob_results,
            max_results: GLOB_MAX_RESULTS,
            max_meta_bytes: SEARCH_META_MAX_BYTES,
            raw_output_max_bytes: RAW_OUTPUT_MAX_BYTES,
            grace_ms: SEARCH_GRACE_MS,
            stderr_max_bytes: SEARCH_STDERR_MAX_BYTES,
            timeout_ms: SEARCH_TIMEOUT_MS,
        }
    }
}

/// Validated `glob` arguments (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:57-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobInput {
    pub pattern: String,
    pub path: Option<String>,
}

/// Inline page of a capped `glob` result plus top-level spread
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:139-146`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobSample {
    /// Paths shown inline, grouped by top-level entry in modification-time order within each group.
    pub items: Vec<String>,
    /// Distinct top-level entries represented in `items`.
    pub shown: usize,
    /// Distinct top-level entries across the complete result.
    pub total: usize,
}

/// Structured outcome returned by [`crate::search::execute_glob`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobToolOutcome {
    pub root: String,
    pub paths: Vec<String>,
    pub incomplete: Option<String>,
    pub rendered: String,
    pub meta: SearchMeta,
}

impl GlobToolOutcome {
    /// Serialize canonical value + presentation metadata to pure-`std` JSON.
    pub fn to_value_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"root\":");
        out.push_str(&json_escape(&self.root));
        out.push_str(",\"paths\":[");
        for (i, p) in self.paths.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&json_escape(p));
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

/// Model-facing tool description matching `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:316,325-327`.
pub fn glob_description(caps: &GlobToolCaps) -> String {
    let over_cap = if caps.sample_over_cap_glob_results {
        "is sampled across top-level entries"
    } else {
        "keeps the first paths"
    };
    format!(
        "Find files, not directories, whose paths match a glob pattern, including hidden and ignored files. \
Returns up to {} paths in modification-time order; a larger result {over_cap} \
and reports where the complete list was saved.",
        caps.max_results
    )
}

fn glob_args_error(message: &str) -> ToolFailure {
    ToolFailure::with_info(
        message.to_owned(),
        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
    )
}

/// Validate `glob` arguments (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:79-83`).
pub fn parse_glob_args(pattern: &str, path: Option<&str>) -> Result<GlobInput, ToolFailure> {
    if pattern.trim().is_empty() {
        return Err(glob_args_error("pattern must be a non-empty string"));
    }
    if let Some(p) = path {
        if p.trim().is_empty() {
            return Err(glob_args_error(
                "path must be a non-empty string when given",
            ));
        }
    }
    Ok(GlobInput {
        pattern: pattern.to_owned(),
        path: path.map(str::to_owned),
    })
}

/// Matches JS `/^[\w .-]+$/`: non-empty ASCII word chars, space, dot, or hyphen.
fn is_simple_dir_segment(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b' ' | b'.' | b'-'))
}

/// Build the fixed `rg --files` plain argv vector (no shell, no quoting)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:105-133`).
pub fn build_glob_command(input: &GlobInput) -> Vec<String> {
    let segments: Vec<&str> = input.pattern.split('/').collect();
    let directories = if segments.len() > 1 {
        &segments[..segments.len() - 1]
    } else {
        &[]
    };

    let mut pruning: Vec<String> = Vec::new();
    if input.path.is_none()
        && !directories.is_empty()
        && directories.iter().all(|part| {
            is_simple_dir_segment(part)
                && *part != "."
                && *part != ".."
                && !GLOB_VCS_EXCLUDES.contains(part)
        })
    {
        let mut seen = HashSet::new();
        let mut unique = Vec::new();
        for dir in directories {
            if seen.insert(*dir) {
                unique.push(*dir);
            }
        }
        let directory_glob = format!("--glob={{{}}}/", unique.join(","));
        if directory_glob.len() + "--glob=!**".len() + 2 <= DIRECTORY_PRUNING_ARGV_BUDGET_BYTES {
            pruning.push("--glob=!**".to_owned());
            pruning.push(directory_glob);
        }
    }

    let mut parts = Vec::with_capacity(
        5 + pruning.len() + GLOB_VCS_EXCLUDES.len() * 2 + if input.path.is_some() { 2 } else { 0 },
    );
    parts.push("--files".to_owned());
    parts.extend(pruning);
    parts.push(format!("--glob={}", input.pattern));
    parts.push("--sort=modified".to_owned());
    parts.push("--no-ignore".to_owned());
    parts.push("--hidden".to_owned());
    for name in GLOB_VCS_EXCLUDES {
        parts.push(format!("--glob=!**/{name}"));
        parts.push(format!("--glob=!**/{name}/**"));
    }
    if let Some(ref path) = input.path {
        parts.push("--".to_owned());
        parts.push(path.clone());
    }
    parts
}

fn strip_leading_separators(path: &str) -> &str {
    path.trim_start_matches(MAIN_SEPARATOR)
}

fn relative_to_search_root<'a>(path: &'a str, root: &str) -> &'a str {
    let sep = MAIN_SEPARATOR;
    if root == "." {
        let dot_sep = format!(".{sep}");
        return path.strip_prefix(&dot_sep).unwrap_or(path);
    }
    let trimmed_root = root.trim_end_matches(sep);
    if trimmed_root.is_empty() {
        return strip_leading_separators(path);
    }
    if path == trimmed_root {
        return "";
    }
    let prefix = format!("{trimmed_root}{sep}");
    if let Some(rest) = path.strip_prefix(&prefix) {
        return rest;
    }
    path
}

fn top_level_segment(path: &str) -> &str {
    let trimmed = strip_leading_separators(path);
    match trimmed.find(MAIN_SEPARATOR) {
        Some(cut) => &trimmed[..cut],
        None => trimmed,
    }
}

/// Round-robin sample an over-cap `glob` path list across distinct top-level entries
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:194-224`).
///
/// Exhausted groups drop out immediately so skewed trees do not rescan completed entries.
pub fn sample_across_top_level(paths: &[String], max_items: usize, root: &str) -> GlobSample {
    struct Group {
        items: Vec<String>,
        next_index: usize,
    }

    let mut group_index: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Group> = Vec::new();
    let mut active: Vec<usize> = Vec::new();

    for path in paths {
        let key = top_level_segment(relative_to_search_root(path, root)).to_owned();
        if let Some(&idx) = group_index.get(&key) {
            groups[idx].items.push(path.clone());
        } else {
            let idx = groups.len();
            group_index.insert(key, idx);
            groups.push(Group {
                items: vec![path.clone()],
                next_index: 0,
            });
            active.push(idx);
        }
    }

    let total = groups.len();
    let mut taken: Vec<Vec<String>> = vec![Vec::new(); total];
    let mut shown = 0usize;
    let mut count = 0usize;

    while !active.is_empty() && count < max_items {
        let mut next_active = Vec::with_capacity(active.len());
        for idx in active {
            if count >= max_items {
                break;
            }
            let g = &mut groups[idx];
            if g.next_index < g.items.len() {
                if taken[idx].is_empty() {
                    shown += 1;
                }
                taken[idx].push(g.items[g.next_index].clone());
                g.next_index += 1;
                count += 1;
                if g.next_index < g.items.len() {
                    next_active.push(idx);
                }
            }
        }
        active = next_active;
    }

    let mut items = Vec::with_capacity(count);
    for bucket in taken {
        items.extend(bucket);
    }

    GlobSample {
        items,
        shown,
        total,
    }
}

fn format_glob_page(
    items: &[String],
    seen: usize,
    spill_ref: Option<&SpillRef>,
    basis: &str,
) -> String {
    let body = items.join("\n");
    let recovery = match spill_ref {
        Some(r) => format!(
            "Full sorted result stored at: {}. {}",
            r.locator, r.retrieval_hint
        ),
        None => "The complete result could not be saved; narrow pattern or path to see more."
            .to_owned(),
    };
    format!(
        "{body}\n\n(Showing {} of {seen} paths{basis} {recovery})",
        items.len()
    )
}

/// Format a capped sampled `glob` page and recovery notice
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:235-242`).
pub fn format_glob_output(
    sample: &GlobSample,
    seen: usize,
    spill_ref: Option<&SpillRef>,
) -> String {
    let basis = if sample.total == seen {
        ".".to_owned()
    } else {
        let narrow = if sample.shown < sample.total {
            " Narrow path to inspect a specific subtree."
        } else {
            ""
        };
        format!(
            ", sampled across {} of the {} top-level entries this pattern matched instead of taken in modification-time order.{narrow}",
            sample.shown, sample.total
        )
    };
    format_glob_page(&sample.items, seen, spill_ref, &basis)
}

/// Bound and format one canonical path list relative to its search root
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:254-262`).
pub fn render_glob_paths(
    paths: &[String],
    caps: &GlobToolCaps,
    root: &str,
    spill_ref: Option<&SpillRef>,
) -> String {
    if paths.is_empty() {
        return "No files found".to_owned();
    }
    if paths.len() <= caps.max_results {
        return paths.join("\n");
    }
    if !caps.sample_over_cap_glob_results {
        return format_glob_page(&paths[..caps.max_results], paths.len(), spill_ref, ".");
    }
    format_glob_output(
        &sample_across_top_level(paths, caps.max_results, root),
        paths.len(),
        spill_ref,
    )
}

/// Compute the inline card page matching [`render_glob_paths`]
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:274-278`).
pub fn glob_card_page(paths: &[String], caps: &GlobToolCaps, root: &str) -> (Vec<String>, bool) {
    if paths.len() <= caps.max_results {
        return (paths.to_vec(), false);
    }
    if !caps.sample_over_cap_glob_results {
        return (paths[..caps.max_results].to_vec(), true);
    }
    (
        sample_across_top_level(paths, caps.max_results, root).items,
        true,
    )
}

/// Pending-call presentation for `glob`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:287-290`).
pub fn present_glob_call(pattern: &str, path: Option<&str>) -> GenericCallView {
    let where_clause = match path {
        Some(p) => format!(" in {p}"),
        None => String::new(),
    };
    GenericCallView {
        card: "generic",
        title: format!("Glob {pattern}{where_clause}"),
        kind: "search",
        raw_input: pattern.to_owned(),
    }
}

/// Completed-call presentation for `glob` from opaque serialized `meta`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:303-308`).
pub fn present_glob_result(is_error: bool, meta_json: Option<&str>) -> Option<SearchResultView> {
    if is_error {
        return None;
    }
    let view = search_view_from_json(meta_json?)?;
    match view {
        SearchResultView::Paths { .. } => Some(view),
        SearchResultView::Matches { .. } => None,
    }
}
