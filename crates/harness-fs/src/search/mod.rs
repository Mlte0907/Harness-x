//! `harness-fs::search` — Ripgrep-backed `glob` and `grep` filesystem discovery tools
//! executed via `harness-exec::LocalSubprocess` with plain argv vectors (no shell),
//! scrubbed environment, bounded raw/stderr/meta caps, partial-search diagnostics,
//! and replayable search-card presentation helpers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/index.ts:50-144` (`Config`, positive
//!     integer & `MAX_TIMER_DELAY_MS` validation, `apply`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/search-core.ts:25-453`
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:24-409`
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:23-386`
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:38-192`
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/direct-call.ts:1-28`
//!   - `upstream/dsh/packages/util/ripgrep/src/index.ts:15-40`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (subprocess execution confined behind
//!     `harness-exec::LocalSubprocess`; zero ambient side effects in `harness-core`,
//!     Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (`declared_caps = [Cap::Fs]` on `glob`
//!     and `grep`, Invariant #2)
//!   - `upstream/blood-guide/ownership.txt:39-48` (consuming `LocalSubprocessHandle::close(self)`,
//!     Invariant #4)
//!   - `upstream/blood-guide/style.txt:36-52` (grouped `search/` module, closed enums)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`)**:
//!   - `exec-host` remote search, concrete `spillStore` backend (`SpillStoreSeam` defaults
//!     to `None`), and `fs-sandbox` containment (optional `confined_root` defense-in-depth
//!     provided here) are deferred to subsequent batches (`docs/tasks/M2-batch4.yaml`).
//!   - `fs_tools(FsToolContext)` retains its 4-tool signature (`read`/`write`/`edit`/`apply_patch`);
//!     `glob` and `grep` are exposed via [`search_tools`], [`glob_tool`], and [`grep_tool`].

pub mod core;
pub mod glob;
pub mod grep;
pub(crate) mod json;
pub mod presentation;

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use harness_caps::Cap;
use harness_core::{
    ToolDefinition, ToolErrorInfo, ToolExecutionRequest, ToolExecutionSuccess, ToolFailure,
    ToolInput,
};
use harness_exec::{LocalSubprocess, MAX_TIMER_DELAY_MS};

use crate::search::json::{parse_json, JsonVal};
use crate::tools::SessionCwdFn;

pub use core::{
    classify_search_run, interpret_ripgrep, preview_line, resolve_rg_path, resolve_rg_path_with,
    retain_glob_paths, retain_grep_matches, run_ripgrep, stderr_excerpt, to_workdir_relative,
    try_save_formatted_result, with_partial_diagnostics, GrepMatch, Omitted, RetainedItems,
    RipgrepOutcome, RipgrepRun, RunRipgrepRequest, SearchError, SearchErrorCode, SearchRunOutcome,
    SpillRef, SpillStoreSeam, PARTIAL_SEARCH_NOTE, RAW_OUTPUT_MAX_BYTES, RG_PATH_ENV,
    SEARCH_ERROR_CODES, SEARCH_GRACE_MS, SEARCH_META_MAX_BYTES, SEARCH_STDERR_MAX_BYTES,
    SEARCH_TIMEOUT_MS,
};
pub use glob::{
    build_glob_command, format_glob_output, glob_card_page, glob_description, parse_glob_args,
    present_glob_call, present_glob_result, render_glob_paths, sample_across_top_level, GlobInput,
    GlobSample, GlobToolCaps, GlobToolOutcome, GLOB_GUIDANCE, GLOB_GUIDANCE_ORDER,
    GLOB_GUIDANCE_RETIREMENT, GLOB_MAX_RESULTS, GLOB_PARAMETERS_SCHEMA, GLOB_VCS_EXCLUDES,
};
pub use grep::{
    build_grep_command, format_grep_matches, format_grep_output, format_retained_grep,
    grep_description, parse_grep_args, parse_grep_matches, present_grep_call, present_grep_result,
    validate_include, GrepInput, GrepToolCaps, GrepToolOutcome, GREP_GUIDANCE, GREP_GUIDANCE_ORDER,
    GREP_GUIDANCE_RETIREMENT, GREP_MAX_LINE_BYTES, GREP_MAX_MATCHES, GREP_PARAMETERS_SCHEMA,
};
pub use presentation::{
    glob_search_meta, grep_search_meta, group_matches_by_file, search_view_from_json,
    search_view_from_meta, GenericCallView, SearchFileMatches, SearchLineMatch, SearchMeta,
    SearchResultView,
};

/// Plugin-equivalent configuration for `glob` and `grep`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/index.ts:58-97`).
///
/// `sample_over_cap_glob_results` is an explicit deployment choice with no hidden default
/// (use [`SearchToolConfig::new`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchToolConfig {
    /// Whether an over-cap `glob` page is sampled across top-level entries instead of taking mtime head.
    pub sample_over_cap_glob_results: bool,
    /// Max paths retained inline by `glob`.
    pub glob_max_results: usize,
    /// Max flat matches retained inline by `grep`.
    pub grep_max_matches: usize,
    /// Max UTF-8 bytes per matched-line preview.
    pub grep_max_line_bytes: usize,
    /// Max serialized UTF-8 bytes of `presentationMeta`.
    pub search_meta_max_bytes: usize,
    /// Max complete raw `rg` stdout bytes parsed in memory.
    pub raw_output_max_bytes: usize,
    /// Terminate-escalation grace period (ms), bounded by [`MAX_TIMER_DELAY_MS`].
    pub grace_ms: u64,
    /// Max retained stderr tail bytes.
    pub stderr_max_bytes: usize,
    /// Cooperative tool-call timeout budget (ms).
    pub timeout_ms: u64,
    /// Optional explicit ripgrep binary path (takes priority over `HARNESS_RG_PATH` and `PATH`).
    pub rg_path: Option<PathBuf>,
}

impl SearchToolConfig {
    /// Construct configuration with explicit `sample_over_cap_glob_results` and upstream defaults.
    pub fn new(sample_over_cap_glob_results: bool) -> Self {
        Self {
            sample_over_cap_glob_results,
            glob_max_results: GLOB_MAX_RESULTS,
            grep_max_matches: GREP_MAX_MATCHES,
            grep_max_line_bytes: GREP_MAX_LINE_BYTES,
            search_meta_max_bytes: SEARCH_META_MAX_BYTES,
            raw_output_max_bytes: RAW_OUTPUT_MAX_BYTES,
            grace_ms: SEARCH_GRACE_MS,
            stderr_max_bytes: SEARCH_STDERR_MAX_BYTES,
            timeout_ms: SEARCH_TIMEOUT_MS,
            rg_path: None,
        }
    }

    /// Validate positive-integer caps and `grace_ms <= MAX_TIMER_DELAY_MS`
    /// (`upstream/dsh/packages/fs/tool-fs-search/src/index.ts:98-124`).
    pub fn validate(&self) -> Result<(), SearchError> {
        let check_pos = |name: &str, value: u64| -> Result<(), SearchError> {
            if value < 1 {
                return Err(SearchError::new(
                    SearchErrorCode::SearchFailed,
                    format!("tool-fs-search: {name} must be a positive integer"),
                    format!("{name} >= 1"),
                    value.to_string(),
                    "harness-fs::search::SearchToolConfig::validate (dsh tool-fs-search/src/index.ts:98-124)",
                    format!("set {name} to a positive integer (>= 1)"),
                ));
            }
            Ok(())
        };

        check_pos("globMaxResults", self.glob_max_results as u64)?;
        check_pos("grepMaxMatches", self.grep_max_matches as u64)?;
        check_pos("grepMaxLineBytes", self.grep_max_line_bytes as u64)?;
        check_pos("searchMetaMaxBytes", self.search_meta_max_bytes as u64)?;
        check_pos("rawOutputMaxBytes", self.raw_output_max_bytes as u64)?;
        check_pos("graceMs", self.grace_ms)?;
        if self.grace_ms > MAX_TIMER_DELAY_MS {
            return Err(SearchError::new(
                SearchErrorCode::SearchFailed,
                format!("tool-fs-search: graceMs must be no greater than {MAX_TIMER_DELAY_MS}"),
                format!("1 <= graceMs <= {MAX_TIMER_DELAY_MS}"),
                self.grace_ms.to_string(),
                "harness-fs::search::SearchToolConfig::validate (dsh tool-fs-search/src/index.ts:119-121)",
                format!("set grace_ms to at most {MAX_TIMER_DELAY_MS}"),
            ));
        }
        check_pos("stderrMaxBytes", self.stderr_max_bytes as u64)?;
        check_pos("timeoutMs", self.timeout_ms)?;
        Ok(())
    }

    /// Project resolved [`GlobToolCaps`].
    pub const fn glob_caps(&self) -> GlobToolCaps {
        GlobToolCaps {
            sample_over_cap_glob_results: self.sample_over_cap_glob_results,
            max_results: self.glob_max_results,
            max_meta_bytes: self.search_meta_max_bytes,
            raw_output_max_bytes: self.raw_output_max_bytes,
            grace_ms: self.grace_ms,
            stderr_max_bytes: self.stderr_max_bytes,
            timeout_ms: self.timeout_ms,
        }
    }

    /// Project resolved [`GrepToolCaps`].
    pub const fn grep_caps(&self) -> GrepToolCaps {
        GrepToolCaps {
            max_matches: self.grep_max_matches,
            max_line_bytes: self.grep_max_line_bytes,
            max_meta_bytes: self.search_meta_max_bytes,
            raw_output_max_bytes: self.raw_output_max_bytes,
            grace_ms: self.grace_ms,
            stderr_max_bytes: self.stderr_max_bytes,
            timeout_ms: self.timeout_ms,
        }
    }
}

/// Shared dependency bundle injected into `glob` and `grep` tools.
#[derive(Clone)]
pub struct SearchToolContext {
    /// Local subprocess provider spawning `rg` with scrubbed env and process-group teardown.
    pub subprocess: Arc<LocalSubprocess>,
    /// Validated search caps and optional explicit `rg_path`.
    pub config: SearchToolConfig,
    /// Optional session working-directory resolver (defaults to `std::env::current_dir()`).
    pub session_cwd: Option<SessionCwdFn>,
    /// Optional best-effort formatted-result spill seam (`None` by default).
    pub spill_store: Option<Arc<dyn SpillStoreSeam>>,
    /// Optional cooperative cancellation flag.
    pub abort: Option<Arc<AtomicBool>>,
    /// Optional canonical containment root (`own-design` defense-in-depth prior to P0 sandbox batch).
    pub confined_root: Option<PathBuf>,
}

impl SearchToolContext {
    /// Construct a context backed by `subprocess` and `config`.
    pub fn new(subprocess: Arc<LocalSubprocess>, config: SearchToolConfig) -> Self {
        Self {
            subprocess,
            config,
            session_cwd: None,
            spill_store: None,
            abort: None,
            confined_root: None,
        }
    }

    /// Attach a fixed session working directory.
    pub fn with_session_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        let cwd = cwd.into();
        self.session_cwd = Some(Arc::new(move || Some(cwd.clone())));
        self
    }

    /// Attach a dynamic session working-directory provider.
    pub fn with_session_cwd_provider(mut self, provider: SessionCwdFn) -> Self {
        self.session_cwd = Some(provider);
        self
    }

    /// Attach an optional formatted-result spill seam.
    pub fn with_spill_store(mut self, store: Arc<dyn SpillStoreSeam>) -> Self {
        self.spill_store = Some(store);
        self
    }

    /// Attach an optional cancellation flag.
    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }

    /// Attach an optional canonical containment root rejecting escapes outside `root`.
    pub fn with_confined_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.confined_root = Some(root.into());
        self
    }

    fn resolve_workdir(&self) -> Result<PathBuf, SearchError> {
        if let Some(dir) = self.session_cwd.as_ref().and_then(|f| f()) {
            return Ok(dir);
        }
        std::env::current_dir().map_err(|err| {
            SearchError::new(
                SearchErrorCode::SearchFailed,
                format!("search could not resolve current working directory: {err}"),
                "valid session or process working directory",
                err.to_string(),
                "harness-fs::search::SearchToolContext::resolve_workdir (dsh tool-fs-search/src/search-core.ts:282-284)",
                "configure an existing session_cwd or ensure the process working directory exists",
            )
        })
    }

    fn check_confinement(
        &self,
        workdir: &Path,
        search_path: Option<&str>,
    ) -> Result<(), SearchError> {
        let Some(ref root) = self.confined_root else {
            return Ok(());
        };
        let canonical_root = std::fs::canonicalize(root).map_err(|err| {
            SearchError::new(
                SearchErrorCode::SearchFailed,
                format!("search confined_root could not be canonicalized: {err}"),
                "existing canonical confined_root directory",
                err.to_string(),
                "harness-fs::search::SearchToolContext::check_confinement",
                "ensure confined_root exists before running search tools",
            )
        })?;

        let check_one = |candidate: &Path, label: &str| -> Result<(), SearchError> {
            let resolved = canonicalize_or_normalize(candidate);
            if !resolved.starts_with(&canonical_root) {
                return Err(SearchError::new(
                    SearchErrorCode::SearchFailed,
                    format!("search {label} escapes confined_root"),
                    format!("path within {}", canonical_root.display()),
                    resolved.display().to_string(),
                    "harness-fs::search::SearchToolContext::check_confinement",
                    "pass a search path inside the configured workspace root",
                ));
            }
            Ok(())
        };

        check_one(workdir, "workdir")?;
        if let Some(p) = search_path {
            let target = if Path::new(p).is_absolute() {
                PathBuf::from(p)
            } else {
                workdir.join(p)
            };
            check_one(&target, "path")?;
        }
        Ok(())
    }
}

fn canonicalize_or_normalize(path: &Path) -> PathBuf {
    if let Ok(canon) = std::fs::canonicalize(path) {
        return canon;
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

/// Execute `glob` directly via `LocalSubprocess` + `rg`, returning canonical paths,
/// model-facing rendered text, and byte-bounded `SearchMeta`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:365-407`).
pub fn execute_glob(
    ctx: &SearchToolContext,
    input: &GlobInput,
) -> Result<GlobToolOutcome, SearchError> {
    ctx.config.validate()?;
    let caps = ctx.config.glob_caps();
    let workdir = ctx.resolve_workdir()?;
    ctx.check_confinement(&workdir, input.path.as_deref())?;
    let rg_path = resolve_rg_path(ctx.config.rg_path.as_deref())?;
    let argv = build_glob_command(input);

    let run = run_ripgrep(
        &ctx.subprocess,
        &RunRipgrepRequest {
            rg_path: &rg_path,
            workdir: &workdir,
            tool_name: "glob",
            argv: &argv,
            raw_output_max_bytes: caps.raw_output_max_bytes,
            grace_ms: caps.grace_ms,
            stderr_max_bytes: caps.stderr_max_bytes,
            timeout_ms: caps.timeout_ms,
            abort: ctx.abort.clone(),
        },
    )?;

    let root = match input.path.as_deref() {
        None => ".".to_owned(),
        Some(p) => to_workdir_relative(p, &run.workdir),
    };

    let mut all = Vec::new();
    for line in run.stdout.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        all.push(to_workdir_relative(line, &run.workdir));
    }

    let incomplete = match classify_search_run("glob", &run, all.len()) {
        SearchRunOutcome::Complete => None,
        SearchRunOutcome::Partial { incomplete } => Some(incomplete),
        SearchRunOutcome::Fatal(err) => return Err(err),
    };

    let spill_ref = if all.len() > caps.max_results {
        try_save_formatted_result(ctx.spill_store.as_deref(), "glob-results.txt", &all.join("\n"))
    } else {
        None
    };

    let rendered = with_partial_diagnostics(
        &render_glob_paths(&all, &caps, &root, spill_ref.as_ref()),
        incomplete.as_deref(),
    );
    let (card_items, card_truncated) = glob_card_page(&all, &caps, &root);
    let meta = glob_search_meta(&card_items, card_truncated, all.len(), caps.max_meta_bytes);

    Ok(GlobToolOutcome {
        root,
        paths: all,
        incomplete,
        rendered,
        meta,
    })
}

/// Execute `grep` directly via `LocalSubprocess` + `rg --json`, returning canonical matches,
/// model-facing rendered text, and byte-bounded `SearchMeta`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:346-385`).
pub fn execute_grep(
    ctx: &SearchToolContext,
    input: &GrepInput,
) -> Result<GrepToolOutcome, SearchError> {
    ctx.config.validate()?;
    let caps = ctx.config.grep_caps();
    let workdir = ctx.resolve_workdir()?;
    ctx.check_confinement(&workdir, input.path.as_deref())?;
    let rg_path = resolve_rg_path(ctx.config.rg_path.as_deref())?;
    let argv = build_grep_command(input);

    let run = run_ripgrep(
        &ctx.subprocess,
        &RunRipgrepRequest {
            rg_path: &rg_path,
            workdir: &workdir,
            tool_name: "grep",
            argv: &argv,
            raw_output_max_bytes: caps.raw_output_max_bytes,
            grace_ms: caps.grace_ms,
            stderr_max_bytes: caps.stderr_max_bytes,
            timeout_ms: caps.timeout_ms,
            abort: ctx.abort.clone(),
        },
    )?;

    let parsed = parse_grep_matches(&run.stdout)?;
    let all: Vec<GrepMatch> = parsed
        .into_iter()
        .map(|raw| GrepMatch {
            path: to_workdir_relative(&raw.path, &run.workdir),
            line_number: raw.line_number,
            line: raw.line,
        })
        .collect();

    let incomplete = match classify_search_run("grep", &run, all.len()) {
        SearchRunOutcome::Complete => None,
        SearchRunOutcome::Partial { incomplete } => Some(incomplete),
        SearchRunOutcome::Fatal(err) => return Err(err),
    };

    let retained = retain_grep_matches(&all, caps.max_matches, caps.max_line_bytes);
    let spill_ref = if all.len() > caps.max_matches {
        let previewed_all: Vec<GrepMatch> = all
            .iter()
            .map(|m| GrepMatch {
                path: m.path.clone(),
                line_number: m.line_number,
                line: preview_line(&m.line, caps.max_line_bytes),
            })
            .collect();
        let full_text = format!(
            "Found {} {}\n\n{}",
            all.len(),
            grep::match_noun(all.len()),
            format_grep_matches(&previewed_all)
        );
        try_save_formatted_result(ctx.spill_store.as_deref(), "grep-results.txt", &full_text)
    } else {
        None
    };

    let rendered = with_partial_diagnostics(
        &format_retained_grep(&retained, spill_ref.as_ref()),
        incomplete.as_deref(),
    );
    let meta = grep_search_meta(&retained, caps.max_meta_bytes);

    Ok(GrepToolOutcome {
        matches: all,
        incomplete,
        rendered,
        meta,
    })
}

/// Construct the model-facing `glob` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:315-384`).
pub fn glob_tool(ctx: SearchToolContext) -> Result<ToolDefinition, SearchError> {
    ctx.config.validate()?;
    let description = glob_description(&ctx.config.glob_caps());
    Ok(ToolDefinition::new("glob", description, move |req| {
        let (pattern, path, _) = extract_search_args(req, false)?;
        let input = parse_glob_args(&pattern, path.as_deref())?;
        let outcome = execute_glob(&ctx, &input).map_err(|err| err.to_tool_failure())?;
        Ok(ToolExecutionSuccess::new(
            outcome.to_value_json(),
            vec![outcome.rendered],
        ))
    })
    .with_declared_caps([Cap::Fs]))
}

/// Construct the model-facing `grep` [`ToolDefinition`] (`declared_caps = [Cap::Fs]`)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:292-360`).
pub fn grep_tool(ctx: SearchToolContext) -> Result<ToolDefinition, SearchError> {
    ctx.config.validate()?;
    let description = grep_description(&ctx.config.grep_caps());
    Ok(ToolDefinition::new("grep", description, move |req| {
        let (pattern, path, include) = extract_search_args(req, true)?;
        let input = parse_grep_args(&pattern, path.as_deref(), include.as_deref())?;
        let outcome = execute_grep(&ctx, &input).map_err(|err| err.to_tool_failure())?;
        Ok(ToolExecutionSuccess::new(
            outcome.to_value_json(),
            vec![outcome.rendered],
        ))
    })
    .with_declared_caps([Cap::Fs]))
}

/// Construct the `tool-fs-search` suite (`glob` and `grep`), both declaring `[Cap::Fs]`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/index.ts:111-144`).
pub fn search_tools(ctx: SearchToolContext) -> Result<Vec<ToolDefinition>, SearchError> {
    ctx.config.validate()?;
    Ok(vec![glob_tool(ctx.clone())?, grep_tool(ctx)?])
}

fn invalid_args(message: &str) -> ToolFailure {
    ToolFailure::with_info(
        message.to_owned(),
        ToolErrorInfo::new("ToolArgsError", "INVALID_ARGS"),
    )
}

/// Strictly extract `(pattern, path, include)` from `ToolInput::Map` or JSON `ToolInput::Text`.
/// Rejects non-string field types (numbers, booleans, arrays, objects, `null`) matching
/// `upstream/dsh/packages/fs/tool-fs-search/tests/tools.spec.ts:1211-1236`.
fn extract_search_args(
    req: &ToolExecutionRequest,
    allow_include: bool,
) -> Result<(String, Option<String>, Option<String>), ToolFailure> {
    match &req.arguments {
        ToolInput::Map(map) => {
            let pattern = map
                .get("pattern")
                .cloned()
                .ok_or_else(|| invalid_args("missing required argument `pattern`"))?;
            let path = map.get("path").cloned();
            let include = if allow_include {
                map.get("include").cloned()
            } else {
                None
            };
            Ok((pattern, path, include))
        }
        ToolInput::Text(raw) => {
            let parsed = parse_json(raw)
                .map_err(|msg| invalid_args(&format!("invalid JSON tool arguments: {msg}")))?;
            let Some(obj) = parsed.as_object() else {
                return Err(invalid_args("invalid JSON tool arguments: expected object"));
            };
            let pattern = match obj.get("pattern") {
                Some(JsonVal::Str(s)) => s.clone(),
                Some(_) => return Err(invalid_args("pattern must be a string")),
                None => return Err(invalid_args("missing required argument `pattern`")),
            };
            let path = match obj.get("path") {
                None => None,
                Some(JsonVal::Str(s)) => Some(s.clone()),
                Some(_) => return Err(invalid_args("path must be a string")),
            };
            let include = if allow_include {
                match obj.get("include") {
                    None => None,
                    Some(JsonVal::Str(s)) => Some(s.clone()),
                    Some(_) => return Err(invalid_args("include must be a string")),
                }
            } else {
                None
            };
            Ok((pattern, path, include))
        }
    }
}
