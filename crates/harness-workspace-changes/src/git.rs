//! Pure-`std` Git command construction and plumbing output parsing (zero subprocess spawning).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/git.ts:1-354`
//!     (`TERMINATE_GRACE_MS`, `STDERR_TAIL_BYTES`, `GitRunResult`, `GitLimits`,
//!     `GitRunner.run` argv/env construction, `GitWorkspace`, `locateGitWorkspace`,
//!     `repositoryFilters`, `renormalize`, `snapshotTree` overrides/pathspec, `TreeBlob`,
//!     `treeBlob`, `blobText`, `diffTrees`, `gitlinkPaths`, `ignoredPaths`)
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/index.ts:74-87`
//!     (`resolveGit` macOS `/usr/bin/git` xcode-select stub check)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/git.spec.ts:1-300`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure command-spec
//!     data construction and output parsing only; NEVER spawns git or accesses FS/Env)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded parsing, fail-closed path escape checks,
//!     checked integer parsing, zero panics)
//!   - `AGENTS.md` §6 (redacted `Debug` never leaks paths, stdout/stderr, or env values)

use std::collections::BTreeSet;
use std::fmt;

use crate::error::{WorkspaceChangesError, WorkspaceChangesErrorCode};
use crate::numstat::{parse_numstat_with_limits, NumstatEntry};
use crate::paths::{
    is_inside, normalize_absolute_path, normalize_confined_relative_path, relative_posix,
    resolve_posix,
};
use crate::types::{MAX_NUMSTAT_ENTRIES, MAX_PATH_BYTES};

/// Milliseconds a git child gets to exit after termination starts (`git.ts:9`).
pub const TERMINATE_GRACE_MS: u64 = 2_000;

/// Retained stderr tail for diagnostics (`git.ts:11`).
pub const STDERR_TAIL_BYTES: usize = 16 * 1024;

/// Maximum git filter driver records parsed in one `git config` response (Bar v2 DoS cap).
pub const MAX_FILTER_RECORDS: usize = 8_192;

/// Maximum paths processed by `renormalize`, `gitlinkPaths`, or `ignoredPaths` (Bar v2 DoS cap).
pub const MAX_GIT_PATH_RECORDS: usize = 50_000;

/// Bounds every git command runs under (`git.ts:32-37`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitLimits {
    /// Milliseconds before a command is terminated.
    pub timeout_ms: u64,
    /// In-memory stdout cap in bytes.
    pub output_max_bytes: usize,
}

/// Pure specification of a git command to be executed by a host subprocess runner
/// (`git.ts:52-70`).
#[derive(Clone, PartialEq, Eq)]
pub struct GitCommandSpec {
    /// Executable and arguments (`argv[0]` is the executable). Never shell-interpreted.
    pub argv: Vec<String>,
    /// Working directory for the subprocess.
    pub cwd: String,
    /// Environment overrides (`None` unsets the variable, e.g. `GIT_CONFIG`).
    pub env: Vec<(String, Option<String>)>,
    /// Optional stdin payload.
    pub stdin: Option<String>,
    /// Stdout byte cap.
    pub stdout_max_bytes: usize,
    /// Stderr byte cap (`STDERR_TAIL_BYTES`).
    pub stderr_max_bytes: usize,
    /// Timeout in milliseconds.
    pub timeout_ms: u64,
    /// Termination grace period in milliseconds (`TERMINATE_GRACE_MS`).
    pub grace_ms: u64,
}

impl fmt::Debug for GitCommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitCommandSpec")
            .field("argc", &self.argv.len())
            .field("cwd_bytes", &self.cwd.len())
            .field("env_count", &self.env.len())
            .field("stdin_bytes", &self.stdin.as_ref().map(String::len))
            .field("stdout_max_bytes", &self.stdout_max_bytes)
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

/// Settled git command facts supplied by a host runner (`git.ts:14-20`).
#[derive(Clone, PartialEq, Eq)]
pub struct GitRunResult {
    /// Exit code, or `None` if terminated by signal.
    pub exit_code: Option<i32>,
    /// Collected stdout text.
    pub stdout: String,
    /// Collected stderr tail.
    pub stderr: String,
    /// True when stdout exceeded the configured cap and lost its head.
    pub truncated: bool,
}

impl fmt::Debug for GitRunResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitRunResult")
            .field("exit_code", &self.exit_code)
            .field("stdout_bytes", &self.stdout.len())
            .field("stderr_bytes", &self.stderr.len())
            .field("truncated", &self.truncated)
            .finish()
    }
}

/// Repository enclosing a Session working directory and private snapshot store (`git.ts:99-109`).
#[derive(Clone, PartialEq, Eq)]
pub struct GitWorkspace {
    /// Repository top-level directory.
    pub root: String,
    /// Absolute git directory holding the repository's index.
    pub git_dir: String,
    /// Private directory holding the snapshot object store and scratch indexes.
    pub scratch: String,
    /// Environment routing object writes to the private store and reads through alternates.
    pub env: Vec<(String, String)>,
    /// Work-tree relative paths excluded from snapshots when `scratch` lies inside `root`.
    pub excludes: Vec<String>,
}

impl fmt::Debug for GitWorkspace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitWorkspace")
            .field("root_bytes", &self.root.len())
            .field("git_dir_bytes", &self.git_dir.len())
            .field("scratch_bytes", &self.scratch.len())
            .field("env_count", &self.env.len())
            .field("exclude_count", &self.excludes.len())
            .finish()
    }
}

/// A blob one snapshot tree holds at a path (`git.ts:242-246`).
#[derive(Clone, PartialEq, Eq)]
pub struct TreeBlob {
    /// Hex object ID (SHA-1 or SHA-256).
    pub oid: String,
    /// Object size in bytes.
    pub size: u64,
}

impl fmt::Debug for TreeBlob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TreeBlob")
            .field("oid_len", &self.oid.len())
            .field("size", &self.size)
            .finish()
    }
}

/// Outcome of parsing `git config --show-scope` filter discovery (`git.ts:153-176`).
#[derive(Clone, PartialEq, Eq)]
pub enum FilterQueryOutcome {
    /// Discovered local/worktree filter driver names to disable during snapshots.
    Drivers(BTreeSet<String>),
    /// Exit code 129 (`--show-scope` unsupported on Git < 2.26); fall back to `--local`.
    LegacyUnsupported,
    /// Incomplete, truncated, nonzero, or unrepresentable filter configuration -> skip snapshot.
    Incomplete,
}

impl fmt::Debug for FilterQueryOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Driver names are config identifiers; Debug shows count only (AGENTS.md §6).
            Self::Drivers(names) => f
                .debug_tuple("Drivers")
                .field(&format_args!("{} drivers", names.len()))
                .finish(),
            Self::LegacyUnsupported => f.write_str("LegacyUnsupported"),
            Self::Incomplete => f.write_str("Incomplete"),
        }
    }
}

/// Scrubbed base git command construction (`git.ts:52-70`).
pub fn build_git_command(
    executable: &str,
    args: &[&str],
    cwd: &str,
    extra_env: &[(&str, &str)],
    stdin: Option<String>,
    max_bytes: Option<usize>,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut argv = Vec::with_capacity(args.len().saturating_add(5));
    argv.push(executable.to_owned());
    argv.push("-c".to_owned());
    argv.push("core.hooksPath=/dev/null".to_owned());
    argv.push("-c".to_owned());
    argv.push("core.fsmonitor=false".to_owned());
    for &arg in args {
        argv.push(arg.to_owned());
    }

    let mut env: Vec<(String, Option<String>)> = vec![
        ("GIT_CONFIG".to_owned(), None),
        ("GIT_CONFIG_COUNT".to_owned(), Some("0".to_owned())),
        ("GIT_TERMINAL_PROMPT".to_owned(), Some("0".to_owned())),
        ("GIT_OPTIONAL_LOCKS".to_owned(), Some("0".to_owned())),
        ("LC_ALL".to_owned(), Some("C".to_owned())),
    ];
    for &(k, v) in extra_env {
        if let Some(existing) = env.iter_mut().find(|(ek, _)| ek == k) {
            existing.1 = Some(v.to_owned());
        } else {
            env.push((k.to_owned(), Some(v.to_owned())));
        }
    }

    GitCommandSpec {
        argv,
        cwd: cwd.to_owned(),
        env,
        stdin,
        stdout_max_bytes: max_bytes.unwrap_or(limits.output_max_bytes),
        stderr_max_bytes: STDERR_TAIL_BYTES,
        timeout_ms: limits.timeout_ms,
        grace_ms: TERMINATE_GRACE_MS,
    }
}

/// Whether `git` is usable on `platform` given the resolved executable and optional
/// `/usr/bin/xcode-select -p` exit code (`index.ts:74-87`, `plugin.spec.ts:547-577`).
pub fn is_git_usable_on_platform(
    platform: &str,
    executable: &str,
    xcode_select_exit: Option<i32>,
) -> bool {
    if platform != "darwin" || executable != "/usr/bin/git" {
        return true;
    }
    xcode_select_exit == Some(0)
}

/// Build the macOS Xcode stub probe command (`index.ts:81-84`).
pub fn build_xcode_select_probe_command(home_dir: &str) -> GitCommandSpec {
    GitCommandSpec {
        argv: vec!["/usr/bin/xcode-select".to_owned(), "-p".to_owned()],
        cwd: home_dir.to_owned(),
        env: Vec::new(),
        stdin: None,
        stdout_max_bytes: 4_096,
        stderr_max_bytes: 4_096,
        timeout_ms: 1_000,
        grace_ms: 1_000,
    }
}

/// Build `git rev-parse --show-toplevel --absolute-git-dir --git-path objects` (`git.ts:132`).
pub fn build_locate_workspace_command(
    executable: &str,
    cwd: &str,
    limits: GitLimits,
) -> GitCommandSpec {
    build_git_command(
        executable,
        &[
            "rev-parse",
            "--show-toplevel",
            "--absolute-git-dir",
            "--git-path",
            "objects",
        ],
        cwd,
        &[],
        None,
        None,
        limits,
    )
}

/// Parse `git rev-parse` output into a [`GitWorkspace`] (`git.ts:132-141`).
///
/// Returns `Ok(None)` when `exit_code == Some(128)` and stderr indicates `"not a git repository"`
/// (case-insensitive). Returns `Err` on any other nonzero exit or malformed output.
pub fn parse_locate_workspace_output(
    result: &GitRunResult,
    cwd: &str,
    canonical_scratch: &str,
) -> Result<Option<GitWorkspace>, WorkspaceChangesError> {
    const LOC: &str =
        "harness-workspace-changes::git::parse_locate_workspace_output (git.ts:132-141)";

    if result.exit_code == Some(128)
        && result
            .stderr
            .to_ascii_lowercase()
            .contains("not a git repository")
    {
        return Ok(None);
    }
    ensure_ok(result, "git rev-parse", LOC)?;

    let raw_lines: Vec<&str> = result
        .stdout
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    if raw_lines.len() < 3 {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedGitOutput,
            "git rev-parse returned fewer than 3 path lines",
            "toplevel, git-dir, and objects paths",
            format!("{} lines", raw_lines.len()),
            LOC,
            "ensure git rev-parse output is complete",
        ));
    }

    let root = resolve_posix(cwd, raw_lines[0])?;
    let git_dir = resolve_posix(cwd, raw_lines[1])?;
    let repo_objects = resolve_posix(cwd, raw_lines[2])?;
    let scratch = normalize_absolute_path(canonical_scratch)?;
    let objects = if scratch == "/" {
        "/objects".to_owned()
    } else {
        format!("{scratch}/objects")
    };
    let excludes = if is_inside(&root, &scratch) {
        let rel = relative_posix(&root, &scratch)?;
        if rel.is_empty() {
            Vec::new()
        } else {
            vec![normalize_confined_relative_path(&rel)?]
        }
    } else {
        Vec::new()
    };

    let env = vec![
        ("GIT_OBJECT_DIRECTORY".to_owned(), objects),
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES".to_owned(),
            repo_objects,
        ),
    ];

    Ok(Some(GitWorkspace {
        root,
        git_dir,
        scratch,
        env,
        excludes,
    }))
}

/// Build `git config --show-scope --null --name-only --includes --list` (`git.ts:154-155`).
pub fn build_config_filters_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    limits: GitLimits,
) -> GitCommandSpec {
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(
        executable,
        &[
            "config",
            "--show-scope",
            "--null",
            "--name-only",
            "--includes",
            "--list",
        ],
        &workspace.root,
        &extra_refs,
        None,
        None,
        limits,
    )
}

/// Build `git config --local --null --name-only --includes --list` for Git < 2.26 (`git.ts:158`).
pub fn build_config_local_filters_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    limits: GitLimits,
) -> GitCommandSpec {
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(
        executable,
        &[
            "config",
            "--local",
            "--null",
            "--name-only",
            "--includes",
            "--list",
        ],
        &workspace.root,
        &extra_refs,
        None,
        None,
        limits,
    )
}

/// Parse `git config --show-scope --null --name-only --includes --list` (`git.ts:153-176`).
pub fn parse_repository_filters_scoped(result: &GitRunResult) -> FilterQueryOutcome {
    if result.exit_code == Some(129) {
        return FilterQueryOutcome::LegacyUnsupported;
    }
    if result.exit_code != Some(0) || result.truncated || result.stdout.is_empty() {
        return FilterQueryOutcome::Incomplete;
    }
    if !result.stdout.ends_with('\0') {
        return FilterQueryOutcome::Incomplete;
    }

    let body = &result.stdout[..result.stdout.len() - 1];
    let fields: Vec<&str> = body.split('\0').collect();
    if fields.len() % 2 != 0 || fields.len() / 2 > MAX_FILTER_RECORDS {
        return FilterQueryOutcome::Incomplete;
    }

    let mut drivers = BTreeSet::new();
    for pair in fields.chunks_exact(2) {
        let scope = pair[0];
        let key = pair[1];
        if key.is_empty() {
            return FilterQueryOutcome::Incomplete;
        }
        if scope != "local" && scope != "worktree" {
            continue;
        }
        let Some(driver) = extract_filter_driver(key) else {
            continue;
        };
        if driver.contains('=') || driver.contains('\u{FFFD}') {
            return FilterQueryOutcome::Incomplete;
        }
        drivers.insert(driver.to_owned());
    }

    FilterQueryOutcome::Drivers(drivers)
}

/// Extract `<driver>` from `filter.<driver>.<key>` where `<key>` has no `.` (`git.ts:169`).
fn extract_filter_driver(key: &str) -> Option<&str> {
    let rest = key.strip_prefix("filter.")?;
    let last_dot = rest.rfind('.')?;
    if last_dot == 0 || last_dot + 1 >= rest.len() {
        return None;
    }
    Some(&rest[..last_dot])
}

/// Parse `git config --local --null --name-only --includes --list` fallback (`git.ts:157-162`).
pub fn parse_repository_filters_local(result: &GitRunResult) -> Option<BTreeSet<String>> {
    if result.exit_code != Some(0) || result.truncated || !result.stdout.ends_with('\0') {
        return None;
    }
    let body = &result.stdout[..result.stdout.len() - 1];
    let mut count = 0usize;
    for key in body.split('\0') {
        count += 1;
        if count > MAX_FILTER_RECORDS {
            return None;
        }
        if key.starts_with("filter.") || key == "extensions.worktreeconfig" {
            return None;
        }
    }
    Some(BTreeSet::new())
}

/// Build `-c filter.<name>.{clean,smudge,process,required}` overrides (`git.ts:224-226`).
pub fn build_filter_overrides(drivers: &BTreeSet<String>) -> Vec<String> {
    let mut overrides = Vec::with_capacity(drivers.len().saturating_mul(8));
    for name in drivers {
        overrides.push("-c".to_owned());
        overrides.push(format!("filter.{name}.clean="));
        overrides.push("-c".to_owned());
        overrides.push(format!("filter.{name}.smudge="));
        overrides.push("-c".to_owned());
        overrides.push(format!("filter.{name}.process="));
        overrides.push("-c".to_owned());
        overrides.push(format!("filter.{name}.required=false"));
    }
    overrides
}

/// Build `git [...overrides] add --all --ignore-errors [-- . :(exclude)...]` (`git.ts:228-229`).
pub fn build_stage_all_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    drivers: &BTreeSet<String>,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut args = build_filter_overrides(drivers);
    args.push("add".to_owned());
    args.push("--all".to_owned());
    args.push("--ignore-errors".to_owned());
    if !workspace.excludes.is_empty() {
        args.push("--".to_owned());
        args.push(".".to_owned());
        for excl in &workspace.excludes {
            args.push(format!(":(exclude){excl}"));
        }
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(executable, &arg_refs, &workspace.root, &extra_refs, None, None, limits)
}

/// Build `git [...overrides] ls-files -z -- :(exclude,attr:!filter)` (`git.ts:183`).
pub fn build_ls_files_filtered_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    drivers: &BTreeSet<String>,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut args = build_filter_overrides(drivers);
    args.extend(
        ["ls-files", "-z", "--", ":(exclude,attr:!filter)"]
            .into_iter()
            .map(str::to_owned),
    );
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(executable, &arg_refs, &workspace.root, &extra_refs, None, None, limits)
}

/// Build `git [...overrides] check-attr -z --stdin filter` (`git.ts:186`).
pub fn build_check_attr_filter_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    drivers: &BTreeSet<String>,
    stdin_nul_paths: String,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut args = build_filter_overrides(drivers);
    args.extend(["check-attr", "-z", "--stdin", "filter"].into_iter().map(str::to_owned));
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(
        executable,
        &arg_refs,
        &workspace.root,
        &extra_refs,
        Some(stdin_nul_paths),
        None,
        limits,
    )
}

/// Match exact disabled filter drivers from `ls-files -z` and `check-attr -z` outputs
/// (`git.ts:183-196`, `git.spec.ts:165-179`).
///
/// Returns `None` if either output is incomplete/malformed/mismatched (caller must discard the
/// snapshot and fall back to file-tool captures).
pub fn select_renormalize_paths(
    ls_files: &GitRunResult,
    check_attr: Option<&GitRunResult>,
    drivers: &BTreeSet<String>,
) -> Option<Vec<String>> {
    if ls_files.exit_code != Some(0) || ls_files.truncated || ls_files.stdout.contains('\u{FFFD}') {
        return None;
    }
    if ls_files.stdout.is_empty() {
        return Some(Vec::new());
    }
    let attrs = check_attr?;
    if attrs.exit_code != Some(0) || attrs.truncated || attrs.stdout.contains('\u{FFFD}') {
        return None;
    }
    if !ls_files.stdout.ends_with('\0') || !attrs.stdout.ends_with('\0') {
        return None;
    }

    let listed: Vec<&str> = ls_files.stdout[..ls_files.stdout.len() - 1]
        .split('\0')
        .collect();
    let fields: Vec<&str> = attrs.stdout[..attrs.stdout.len() - 1]
        .split('\0')
        .collect();
    if listed.len() > MAX_GIT_PATH_RECORDS || fields.len() != listed.len().checked_mul(3)? {
        return None;
    }

    let mut matched = Vec::new();
    for (i, &path) in listed.iter().enumerate() {
        let base = i.checked_mul(3)?;
        if fields[base] != path || fields[base + 1] != "filter" {
            return None;
        }
        let driver = fields[base + 2];
        if drivers.contains(driver) {
            matched.push(path.to_owned());
        }
    }
    Some(matched)
}

/// Build `git [...overrides] --literal-pathspecs add --renormalize --pathspec-from-file=- --pathspec-file-nul`
/// (`git.ts:197-198`).
pub fn build_renormalize_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    drivers: &BTreeSet<String>,
    paths: &[String],
    limits: GitLimits,
) -> GitCommandSpec {
    let mut args = build_filter_overrides(drivers);
    args.extend(
        [
            "--literal-pathspecs",
            "add",
            "--renormalize",
            "--pathspec-from-file=-",
            "--pathspec-file-nul",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    let mut stdin = String::new();
    for path in paths {
        stdin.push_str(path);
        stdin.push('\0');
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(
        executable,
        &arg_refs,
        &workspace.root,
        &extra_refs,
        Some(stdin),
        None,
        limits,
    )
}

/// Build `git [...overrides] write-tree` (`git.ts:234`).
pub fn build_write_tree_command(
    executable: &str,
    workspace: &GitWorkspace,
    index_file: &str,
    drivers: &BTreeSet<String>,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut args = build_filter_overrides(drivers);
    args.push("write-tree".to_owned());
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let extra = workspace_env_with_index(workspace, index_file);
    let extra_refs: Vec<(&str, &str)> = extra.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    build_git_command(executable, &arg_refs, &workspace.root, &extra_refs, None, None, limits)
}

/// Validate `git add --all --ignore-errors` exit code: `0` and `1` are accepted (`git.ts:231`).
pub fn check_stage_all_result(result: &GitRunResult) -> Result<(), WorkspaceChangesError> {
    if result.exit_code == Some(0) || result.exit_code == Some(1) {
        return Ok(());
    }
    Err(WorkspaceChangesError::new(
        WorkspaceChangesErrorCode::GitCommandFailed,
        "git add failed",
        "exit code 0 or 1",
        format!("exit_code={:?}", result.exit_code),
        "harness-workspace-changes::git::check_stage_all_result (git.ts:231)",
        "inspect repository permissions or index health",
    ))
}

/// Parse `git write-tree` stdout into a validated hex object ID (`git.ts:234`).
pub fn parse_write_tree_output(result: &GitRunResult) -> Result<String, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::git::parse_write_tree_output (git.ts:234)";
    ensure_ok(result, "git write-tree", LOC)?;
    let oid = result.stdout.trim();
    if !is_valid_git_oid(oid) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedGitOutput,
            "git write-tree did not return a valid hex tree oid",
            "40 or 64 lowercase hex characters",
            format!("oid_len={}", oid.len()),
            LOC,
            "ensure git write-tree succeeded cleanly",
        ));
    }
    Ok(oid.to_owned())
}

/// Build `git ls-tree -z -l <tree> -- <path>` with `GIT_LITERAL_PATHSPECS=1` (`git.ts:261-263`).
pub fn build_ls_tree_blob_command(
    executable: &str,
    workspace: &GitWorkspace,
    tree: &str,
    path: &str,
    limits: GitLimits,
) -> GitCommandSpec {
    let mut extra: Vec<(&str, &str)> = workspace
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    extra.push(("GIT_LITERAL_PATHSPECS", "1"));
    build_git_command(
        executable,
        &["ls-tree", "-z", "-l", tree, "--", path],
        &workspace.root,
        &extra,
        None,
        None,
        limits,
    )
}

/// Parse `git ls-tree -z -l` output into a [`TreeBlob`] (`git.ts:261-267`, `git.spec.ts:288-305`).
///
/// Returns `Ok(None)` when no entry exists or when the entry is a `tree` or `commit` (gitlink).
pub fn parse_tree_blob_output(
    result: &GitRunResult,
) -> Result<Option<TreeBlob>, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::git::parse_tree_blob_output (git.ts:261-267)";
    ensure_ok(result, "git ls-tree", LOC)?;
    let entry = result.stdout.split('\0').next().unwrap_or("");
    if entry.is_empty() {
        return Ok(None);
    }
    let Some((header, _path)) = entry.split_once('\t') else {
        return Ok(None);
    };
    let parts: Vec<&str> = header.split_whitespace().collect();
    if parts.len() != 4 {
        return Ok(None);
    }
    let mode = parts[0];
    let kind = parts[1];
    let oid = parts[2];
    let size_raw = parts[3];
    if mode.is_empty() || !mode.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    if kind != "blob" || !is_valid_git_oid(oid) {
        return Ok(None);
    }
    if size_raw.is_empty() || !size_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let size = size_raw.parse::<u64>().map_err(|_| {
        WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedGitOutput,
            "git ls-tree blob size overflowed u64",
            "u64-representable blob size",
            "size overflow",
            LOC,
            "reject overflowing blob sizes",
        )
    })?;
    Ok(Some(TreeBlob {
        oid: oid.to_owned(),
        size,
    }))
}

/// Build `git cat-file blob <oid>` (`git.ts:280`).
pub fn build_cat_file_blob_command(
    executable: &str,
    workspace: &GitWorkspace,
    oid: &str,
    max_bytes: usize,
    limits: GitLimits,
) -> GitCommandSpec {
    let extra: Vec<(&str, &str)> = workspace
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_git_command(
        executable,
        &["cat-file", "blob", oid],
        &workspace.root,
        &extra,
        None,
        Some(max_bytes),
        limits,
    )
}

/// Validate `git cat-file blob` output against truncation and byte cap (`git.ts:280-283`).
pub fn parse_blob_text_output(
    result: &GitRunResult,
    max_bytes: usize,
) -> Result<String, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::git::parse_blob_text_output (git.ts:280-283)";
    ensure_ok(result, "git cat-file", LOC)?;
    if result.truncated || result.stdout.len() > max_bytes {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "git blob exceeds configured byte cap",
            format!("blob <= {max_bytes} bytes"),
            format!(
                "truncated={} bytes={}",
                result.truncated,
                result.stdout.len()
            ),
            LOC,
            "skip textual diff for oversized blobs",
        ));
    }
    Ok(result.stdout.clone())
}

/// Build `git diff-tree -r -M -z --numstat <before> <after>` (`git.ts:299`).
pub fn build_diff_trees_command(
    executable: &str,
    workspace: &GitWorkspace,
    before: &str,
    after: &str,
    limits: GitLimits,
) -> GitCommandSpec {
    let extra: Vec<(&str, &str)> = workspace
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_git_command(
        executable,
        &["diff-tree", "-r", "-M", "-z", "--numstat", before, after],
        &workspace.root,
        &extra,
        None,
        None,
        limits,
    )
}

/// Parse `git diff-tree` output with truncation and entry bounds (`git.ts:297-304`).
pub fn parse_diff_trees_output(
    before: &str,
    after: &str,
    result: &GitRunResult,
    output_max_bytes: usize,
) -> Result<Vec<NumstatEntry>, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::git::parse_diff_trees_output (git.ts:297-304)";
    if before == after {
        return Ok(Vec::new());
    }
    ensure_ok(result, "git diff-tree", LOC)?;
    if result.truncated {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "git diff-tree output exceeded the configured cap",
            format!("non-truncated stdout <= {output_max_bytes} bytes"),
            "truncated=true",
            LOC,
            "increase output_max_bytes or abandon the turn record",
        ));
    }
    parse_numstat_with_limits(&result.stdout, output_max_bytes, MAX_NUMSTAT_ENTRIES)
}

/// Build `git ls-files -z --stage` (`git.ts:316`).
pub fn build_gitlink_paths_command(
    executable: &str,
    workspace: &GitWorkspace,
    limits: GitLimits,
) -> GitCommandSpec {
    let extra: Vec<(&str, &str)> = workspace
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    build_git_command(
        executable,
        &["ls-files", "-z", "--stage"],
        &workspace.root,
        &extra,
        None,
        None,
        limits,
    )
}

/// Parse `git ls-files -z --stage` for mode `160000` gitlinks (`git.ts:316-322`).
pub fn parse_gitlink_paths_output(
    result: &GitRunResult,
) -> Result<BTreeSet<String>, WorkspaceChangesError> {
    const LOC: &str =
        "harness-workspace-changes::git::parse_gitlink_paths_output (git.ts:316-322)";
    ensure_ok(result, "git ls-files", LOC)?;
    if result.truncated {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "git ls-files output was truncated",
            "complete ls-files output",
            "truncated=true",
            LOC,
            "raise output_max_bytes",
        ));
    }
    let mut links = BTreeSet::new();
    let mut seen = 0usize;
    for entry in result.stdout.split('\0') {
        if entry.is_empty() {
            continue;
        }
        seen += 1;
        if seen > MAX_GIT_PATH_RECORDS {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "git ls-files entry count exceeded MAX_GIT_PATH_RECORDS",
                format!("at most {MAX_GIT_PATH_RECORDS} entries"),
                format!("more than {MAX_GIT_PATH_RECORDS} entries"),
                LOC,
                "cap repository index scan size",
            ));
        }
        if entry.starts_with("160000 ") {
            if let Some((_, path)) = entry.split_once('\t') {
                if !path.is_empty() && path.len() <= MAX_PATH_BYTES {
                    links.insert(normalize_confined_relative_path(path)?);
                }
            }
        }
    }
    Ok(links)
}

/// Build `git check-ignore -z --stdin` (`git.ts:336`).
pub fn build_ignored_paths_command(
    executable: &str,
    workspace: &GitWorkspace,
    paths: &[String],
    limits: GitLimits,
) -> Option<GitCommandSpec> {
    if paths.is_empty() {
        return None;
    }
    let mut stdin = String::new();
    for path in paths {
        stdin.push_str(path);
        stdin.push('\0');
    }
    let extra: Vec<(&str, &str)> = workspace
        .env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    Some(build_git_command(
        executable,
        &["check-ignore", "-z", "--stdin"],
        &workspace.root,
        &extra,
        Some(stdin),
        None,
        limits,
    ))
}

/// Parse `git check-ignore -z --stdin` output (`git.ts:336-340`).
///
/// Exit code `1` means no paths were ignored and returns an empty set; exit code `0` returns the
/// set of ignored paths; any other exit code returns `GitCommandFailed`.
pub fn parse_ignored_paths_output(
    result: &GitRunResult,
) -> Result<BTreeSet<String>, WorkspaceChangesError> {
    const LOC: &str =
        "harness-workspace-changes::git::parse_ignored_paths_output (git.ts:336-340)";
    if result.exit_code == Some(1) {
        return Ok(BTreeSet::new());
    }
    ensure_ok(result, "git check-ignore", LOC)?;
    if result.truncated {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "git check-ignore output was truncated",
            "complete check-ignore output",
            "truncated=true",
            LOC,
            "raise output_max_bytes",
        ));
    }
    let mut ignored = BTreeSet::new();
    for entry in result.stdout.split('\0') {
        if entry.is_empty() {
            continue;
        }
        if ignored.len() >= MAX_GIT_PATH_RECORDS {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "git check-ignore path count exceeded MAX_GIT_PATH_RECORDS",
                format!("at most {MAX_GIT_PATH_RECORDS} paths"),
                format!("more than {MAX_GIT_PATH_RECORDS} paths"),
                LOC,
                "cap checked path batch size",
            ));
        }
        ignored.insert(normalize_confined_relative_path(entry)?);
    }
    Ok(ignored)
}

fn ensure_ok(
    result: &GitRunResult,
    what: &'static str,
    location: &'static str,
) -> Result<(), WorkspaceChangesError> {
    if result.exit_code != Some(0) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::GitCommandFailed,
            format!("{what} failed"),
            "exit code 0",
            format!("exit_code={:?}", result.exit_code),
            location,
            "inspect git repository state or fall back to file-tool captures",
        ));
    }
    Ok(())
}

fn workspace_env_with_index(workspace: &GitWorkspace, index_file: &str) -> Vec<(String, String)> {
    let mut extra = workspace.env.clone();
    extra.push(("GIT_INDEX_FILE".to_owned(), index_file.to_owned()));
    extra
}

fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
