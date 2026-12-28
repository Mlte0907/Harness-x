//! Configuration defaults, fail-closed validation, and baseline identity serialization.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/config.ts:11-141`
//!     (`DEFAULT_PROJECT_ROOT_MARKERS`, `DEFAULT_INSTRUCTION_FILE_CANDIDATES`,
//!     `DEFAULT_LOCAL_INSTRUCTION_FILE_CANDIDATES`, `DEFAULT_MAX_SOURCE_BYTES`,
//!     `Config`, `ResolvedDiscoveryConfig`, `ResolvedConfig`,
//!     `workspaceBaselineIdentity`, `resolveConfig`, `resolveDiscoveryConfig`)
//!   - `upstream/dsh/packages/util/home-paths/src/index.ts:11-31,122-124,221-238`
//!     (`DSH_HOME_DIR_NAME`, `DEFAULT_DSH_HOME_DISPLAY`, `DSH_HOME_ENV`,
//!     `AGENTS_HOME_DIR_NAME`, `DEFAULT_AGENTS_HOME_DISPLAY`, `AGENTS_HOME_ENV`,
//!     `dshHomeDisplay`, `agentsHomeDisplay`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero env/OS home-directory I/O; caller injects
//!     resolved home paths)
//!   - `upstream/blood-guide/traps.txt:19-28` (DoS caps on counts/sizes, checked bounds)
//!   - `AGENTS.md` §6 (structured fail-closed errors; manual `Debug` redacts paths/names)

use std::fmt;

use crate::error::{AgentInstructionsError, AgentInstructionsErrorCode};
use crate::paths::{posix_normalize, posix_relative, MAX_PATH_BYTES};

/// Default directory entry names marking a project root (`config.ts:11`).
pub const DEFAULT_PROJECT_ROOT_MARKERS: [&str; 1] = [".git"];

/// Default same-directory base instruction file candidates (`config.ts:12`).
pub const DEFAULT_INSTRUCTION_FILE_CANDIDATES: [&str; 2] = ["AGENTS.md", "CLAUDE.md"];

/// Default same-directory local overlay instruction file candidates (`config.ts:13`).
pub const DEFAULT_LOCAL_INSTRUCTION_FILE_CANDIDATES: [&str; 2] =
    ["AGENTS.local.md", "CLAUDE.local.md"];

/// Default maximum UTF-8 bytes read from one instruction file (`config.ts:14`).
pub const DEFAULT_MAX_SOURCE_BYTES: usize = 1_048_576;

/// Directory name for the default harness home under the OS home (`home-paths/src/index.ts:12`).
pub const DSH_HOME_DIR_NAME: &str = ".dsh";

/// User-facing symbolic display label for the default harness home (`home-paths/src/index.ts:15`).
pub const DEFAULT_DSH_HOME_DISPLAY: &str = "~/.dsh";

/// Environment variable name that overrides the harness home (`home-paths/src/index.ts:18`).
pub const DSH_HOME_ENV: &str = "DSH_HOME";

/// Directory name for the shared agents root (`home-paths/src/index.ts:21`).
pub const AGENTS_HOME_DIR_NAME: &str = ".agents";

/// User-facing symbolic display label for the default shared agents root
/// (`home-paths/src/index.ts:24`).
pub const DEFAULT_AGENTS_HOME_DISPLAY: &str = "~/.agents";

/// Environment variable name that overrides the shared agents root
/// (`home-paths/src/index.ts:27`).
pub const AGENTS_HOME_ENV: &str = "DSH_AGENTS_HOME";

/// Maximum candidate filenames accepted per candidate list (DoS cap).
pub const MAX_CANDIDATES: usize = 128;

/// Maximum project-root markers accepted (DoS cap).
pub const MAX_ROOT_MARKERS: usize = 128;

/// Maximum UTF-8 byte length of a single candidate or marker filename (DoS cap).
pub const MAX_ENTRY_NAME_BYTES: usize = 1_024;

/// Hard upper cap for `max_source_bytes` (64 MiB DoS cap).
pub const MAX_SOURCE_BYTES_CAP: usize = 64 * 1024 * 1024;

/// Hard upper cap for `max_bytes` render budget (64 MiB DoS cap).
pub const MAX_RENDER_BYTES_CAP: usize = 64 * 1024 * 1024;

/// Caller-injected home roots (zero direct env/OS home-directory I/O).
///
/// Manual `Debug` redacts home directory paths (logs byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct HomeRoots {
    /// Resolved absolute path of the harness home (e.g. `/home/user/.dsh` or `$DSH_HOME`).
    pub dsh_home: String,
    /// Resolved absolute path of the default harness home (`~/.dsh`), used to decide whether
    /// `dsh_home` displays as `~/.dsh` or `$DSH_HOME`.
    pub default_dsh_home: String,
    /// Resolved absolute path of the shared agents root (e.g. `/home/user/.agents`).
    pub agents_home: String,
    /// Resolved absolute path of the default shared agents root (`~/.agents`).
    pub default_agents_home: String,
}

impl HomeRoots {
    /// Construct home roots when the resolved paths equal the default OS home locations.
    pub fn with_os_home(os_home: &str) -> Self {
        let base = os_home.trim_end_matches('/');
        let dsh = if base.is_empty() {
            format!("/{DSH_HOME_DIR_NAME}")
        } else {
            format!("{base}/{DSH_HOME_DIR_NAME}")
        };
        let agents = if base.is_empty() {
            format!("/{AGENTS_HOME_DIR_NAME}")
        } else {
            format!("{base}/{AGENTS_HOME_DIR_NAME}")
        };
        Self {
            default_dsh_home: dsh.clone(),
            dsh_home: dsh,
            default_agents_home: agents.clone(),
            agents_home: agents,
        }
    }

    /// Symbolic display label for `dsh_home` (`home-paths/src/index.ts:221-223`).
    pub fn dsh_home_display(&self) -> String {
        resolve_home_display(
            &self.dsh_home,
            &self.default_dsh_home,
            DEFAULT_DSH_HOME_DISPLAY,
            DSH_HOME_ENV,
        )
    }

    /// Symbolic display label for `agents_home` (`home-paths/src/index.ts:235-237`).
    pub fn agents_home_display(&self) -> String {
        resolve_home_display(
            &self.agents_home,
            &self.default_agents_home,
            DEFAULT_AGENTS_HOME_DISPLAY,
            AGENTS_HOME_ENV,
        )
    }
}

impl fmt::Debug for HomeRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HomeRoots")
            .field("dsh_home_bytes", &self.dsh_home.len())
            .field("agents_home_bytes", &self.agents_home.len())
            .finish()
    }
}

/// Pure display label resolver mirroring `rootDisplay` (`home-paths/src/index.ts:122-124`).
pub fn resolve_home_display(
    resolved_home: &str,
    default_home: &str,
    default_label: &str,
    env_name: &str,
) -> String {
    if posix_normalize(resolved_home) == posix_normalize(default_home) {
        default_label.to_owned()
    } else {
        format!("${env_name}")
    }
}

/// User-facing workspace instruction loader configuration (`config.ts:18-38`).
///
/// Manual `Debug` redacts markers and candidate lists (prints counts only).
#[derive(Clone, PartialEq, Eq)]
pub struct AgentInstructionsConfig {
    /// Directory entries that identify the project root while walking upward from cwd.
    pub project_root_markers: Option<Vec<String>>,
    /// Per-chain UTF-8 byte cap (`0` disables loading, matching `maxBytes <= 0` in `config.ts:25`).
    pub max_bytes: usize,
    /// Maximum UTF-8 bytes read from one instruction file (`>= 1`, default `1_048_576`).
    pub max_source_bytes: Option<usize>,
    /// Ordered same-directory base instruction file candidates.
    pub instruction_file_candidates: Option<Vec<String>>,
    /// Ordered same-directory local-overlay candidates; empty `Some(vec![])` disables overlay.
    pub local_instruction_file_candidates: Option<Vec<String>>,
}

impl AgentInstructionsConfig {
    /// Create a minimal configuration with the given per-chain byte budget and upstream defaults.
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self {
            project_root_markers: None,
            max_bytes,
            max_source_bytes: None,
            instruction_file_candidates: None,
            local_instruction_file_candidates: None,
        }
    }
}

impl fmt::Debug for AgentInstructionsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentInstructionsConfig")
            .field(
                "project_root_markers_count",
                &self.project_root_markers.as_ref().map(Vec::len),
            )
            .field("max_bytes", &self.max_bytes)
            .field("max_source_bytes", &self.max_source_bytes)
            .field(
                "instruction_file_candidates_count",
                &self.instruction_file_candidates.as_ref().map(Vec::len),
            )
            .field(
                "local_instruction_file_candidates_count",
                &self
                    .local_instruction_file_candidates
                    .as_ref()
                    .map(Vec::len),
            )
            .finish()
    }
}

/// Normalized instruction discovery configuration (`config.ts:49-55`).
///
/// Manual `Debug` redacts paths and names (prints lengths/counts only).
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedDiscoveryConfig {
    /// Resolved harness home directory.
    pub dsh_home: String,
    /// Symbolic model-facing display label for `dsh_home` (`~/.dsh` or `$DSH_HOME`).
    pub dsh_home_display: String,
    /// Resolved shared agents home directory.
    pub agents_home: String,
    /// Symbolic model-facing display label for `agents_home` (`~/.agents` or `$DSH_AGENTS_HOME`).
    pub agents_home_display: String,
    /// Project root marker entries.
    pub project_root_markers: Vec<String>,
    /// Sanitized base instruction file candidates.
    pub instruction_file_candidates: Vec<String>,
    /// Sanitized local-overlay instruction file candidates.
    pub local_instruction_file_candidates: Vec<String>,
}

impl fmt::Debug for ResolvedDiscoveryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedDiscoveryConfig")
            .field("dsh_home_bytes", &self.dsh_home.len())
            .field("agents_home_bytes", &self.agents_home.len())
            .field(
                "project_root_markers_count",
                &self.project_root_markers.len(),
            )
            .field(
                "instruction_file_candidates_count",
                &self.instruction_file_candidates.len(),
            )
            .field(
                "local_instruction_file_candidates_count",
                &self.local_instruction_file_candidates.len(),
            )
            .finish()
    }
}

/// Normalized runtime configuration (`config.ts:58-61`).
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedConfig {
    /// Normalized discovery settings.
    pub discovery: ResolvedDiscoveryConfig,
    /// Per-chain UTF-8 byte budget (`0` disables loading).
    pub max_bytes: usize,
    /// Per-file maximum UTF-8 source bytes (`>= 1`).
    pub max_source_bytes: usize,
}

impl fmt::Debug for ResolvedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedConfig")
            .field("discovery", &self.discovery)
            .field("max_bytes", &self.max_bytes)
            .field("max_source_bytes", &self.max_source_bytes)
            .finish()
    }
}

/// Filter same-directory instruction candidates matching `resolveInstructionFileCandidates`
/// (`config.ts:137-141`): drops `""`, `"."`, `".."`, any entry with `/` or `\`, NUL, or
/// exceeding `MAX_ENTRY_NAME_BYTES`.
pub fn resolve_instruction_file_candidates(
    candidates: Option<&[String]>,
    fallback: &[&str],
) -> Vec<String> {
    match candidates {
        Some(list) => list
            .iter()
            .filter(|c| is_valid_same_dir_candidate(c))
            .cloned()
            .collect(),
        None => fallback.iter().map(|&s| s.to_owned()).collect(),
    }
}

fn is_valid_same_dir_candidate(candidate: &str) -> bool {
    !candidate.is_empty()
        && candidate != "."
        && candidate != ".."
        && candidate.len() <= MAX_ENTRY_NAME_BYTES
        && !candidate.contains('/')
        && !candidate.contains('\\')
        && !candidate.contains('\0')
}

/// Validate and normalize discovery configuration (`config.ts:116-135`).
pub fn resolve_discovery_config(
    homes: &HomeRoots,
    project_root_markers: Option<&[String]>,
    instruction_file_candidates: Option<&[String]>,
    local_instruction_file_candidates: Option<&[String]>,
) -> Result<ResolvedDiscoveryConfig, AgentInstructionsError> {
    let location =
        "harness-agent-instructions::config::resolve_discovery_config (upstream: config.ts:116-135)";

    if homes.dsh_home.is_empty()
        || homes.dsh_home.len() > MAX_PATH_BYTES
        || homes.dsh_home.contains('\0')
    {
        return Err(AgentInstructionsError::new(
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
            "dsh_home must be a valid non-empty path without NUL bytes",
            format!("1..={MAX_PATH_BYTES} bytes without NUL"),
            format!("{} bytes", homes.dsh_home.len()),
            location,
            "provide a valid resolved harness home directory",
        ));
    }
    if homes.agents_home.is_empty()
        || homes.agents_home.len() > MAX_PATH_BYTES
        || homes.agents_home.contains('\0')
    {
        return Err(AgentInstructionsError::new(
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
            "agents_home must be a valid non-empty path without NUL bytes",
            format!("1..={MAX_PATH_BYTES} bytes without NUL"),
            format!("{} bytes", homes.agents_home.len()),
            location,
            "provide a valid resolved shared agents home directory",
        ));
    }

    let markers: Vec<String> = match project_root_markers {
        Some(list) => {
            if list.len() > MAX_ROOT_MARKERS {
                return Err(AgentInstructionsError::new(
                    AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
                    "project_root_markers exceeds maximum allowed count",
                    format!("0..={MAX_ROOT_MARKERS} entries"),
                    format!("{} entries", list.len()),
                    location,
                    "reduce project_root_markers to at most MAX_ROOT_MARKERS entries",
                ));
            }
            for (idx, m) in list.iter().enumerate() {
                if !is_valid_same_dir_candidate(m) {
                    return Err(AgentInstructionsError::new(
                        AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
                        "project_root_markers entries must be non-empty single path segments",
                        format!(
                            "non-empty segment (<= {MAX_ENTRY_NAME_BYTES} bytes) other than '.'/'..', without '/', '\\\\', or NUL"
                        ),
                        format!("marker[{idx}] ({} bytes)", m.len()),
                        location,
                        "use single entry names such as \".git\"",
                    ));
                }
            }
            list.to_vec()
        }
        None => DEFAULT_PROJECT_ROOT_MARKERS
            .iter()
            .map(|&s| s.to_owned())
            .collect(),
    };

    if let Some(list) = instruction_file_candidates {
        if list.len() > MAX_CANDIDATES {
            return Err(AgentInstructionsError::new(
                AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
                "instruction_file_candidates exceeds maximum allowed count",
                format!("0..={MAX_CANDIDATES} entries"),
                format!("{} entries", list.len()),
                location,
                "reduce instruction_file_candidates to at most MAX_CANDIDATES entries",
            ));
        }
    }
    if let Some(list) = local_instruction_file_candidates {
        if list.len() > MAX_CANDIDATES {
            return Err(AgentInstructionsError::new(
                AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
                "local_instruction_file_candidates exceeds maximum allowed count",
                format!("0..={MAX_CANDIDATES} entries"),
                format!("{} entries", list.len()),
                location,
                "reduce local_instruction_file_candidates to at most MAX_CANDIDATES entries",
            ));
        }
    }

    Ok(ResolvedDiscoveryConfig {
        dsh_home: posix_normalize(&homes.dsh_home),
        dsh_home_display: homes.dsh_home_display(),
        agents_home: posix_normalize(&homes.agents_home),
        agents_home_display: homes.agents_home_display(),
        project_root_markers: markers,
        instruction_file_candidates: resolve_instruction_file_candidates(
            instruction_file_candidates,
            &DEFAULT_INSTRUCTION_FILE_CANDIDATES,
        ),
        local_instruction_file_candidates: resolve_instruction_file_candidates(
            local_instruction_file_candidates,
            &DEFAULT_LOCAL_INSTRUCTION_FILE_CANDIDATES,
        ),
    })
}

/// Validate and normalize full runtime configuration fail-closed (`config.ts:40-46,92-104`).
pub fn resolve_config(
    config: &AgentInstructionsConfig,
    homes: &HomeRoots,
) -> Result<ResolvedConfig, AgentInstructionsError> {
    let location = "harness-agent-instructions::config::resolve_config (upstream: config.ts:40-46,92-104)";

    if config.max_bytes > MAX_RENDER_BYTES_CAP {
        return Err(AgentInstructionsError::new(
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
            "max_bytes exceeds maximum allowed budget cap",
            format!("0..={MAX_RENDER_BYTES_CAP}"),
            format!("{}", config.max_bytes),
            location,
            "set max_bytes within 0..=MAX_RENDER_BYTES_CAP",
        ));
    }

    let max_source_bytes = config.max_source_bytes.unwrap_or(DEFAULT_MAX_SOURCE_BYTES);
    if max_source_bytes == 0 || max_source_bytes > MAX_SOURCE_BYTES_CAP {
        return Err(AgentInstructionsError::new(
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
            "max_source_bytes must be a positive integer within the source size cap",
            format!("1..={MAX_SOURCE_BYTES_CAP}"),
            format!("{max_source_bytes}"),
            location,
            "set max_source_bytes to at least 1 and at most MAX_SOURCE_BYTES_CAP",
        ));
    }

    let discovery = resolve_discovery_config(
        homes,
        config.project_root_markers.as_deref(),
        config.instruction_file_candidates.as_deref(),
        config.local_instruction_file_candidates.as_deref(),
    )?;

    Ok(ResolvedConfig {
        discovery,
        max_bytes: config.max_bytes,
        max_source_bytes,
    })
}

/// Serialize the stable baseline compatibility identity (`config.ts:71-85`).
///
/// Matches exact upstream JSON key order and formatting so resumed baselines compare identically.
pub fn workspace_baseline_identity(
    config: &ResolvedConfig,
    cwd: &str,
    project_root: &str,
) -> String {
    let rel_root = posix_relative(cwd, project_root);
    let mut out = String::new();
    out.push_str("{\"projectRoot\":");
    push_json_string(&mut out, &rel_root);
    out.push_str(",\"projectRootMarkers\":");
    push_json_string_array(&mut out, &config.discovery.project_root_markers);
    out.push_str(",\"maxBytes\":");
    out.push_str(&config.max_bytes.to_string());
    out.push_str(",\"maxSourceBytes\":");
    out.push_str(&config.max_source_bytes.to_string());
    out.push_str(",\"instructionFileCandidates\":");
    push_json_string_array(&mut out, &config.discovery.instruction_file_candidates);
    out.push_str(",\"localInstructionFileCandidates\":");
    push_json_string_array(
        &mut out,
        &config.discovery.local_instruction_file_candidates,
    );
    out.push('}');
    out
}

/// Pure-`std` JSON string serializer matching `JSON.stringify(string)` (ECMA-262).
pub(crate) fn json_stringify_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len().saturating_add(2));
    push_json_string(&mut out, value);
    out
}

pub(crate) fn push_json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_json_string_array(out: &mut String, values: &[String]) {
    out.push('[');
    for (idx, item) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_string(out, item);
    }
    out.push(']');
}
