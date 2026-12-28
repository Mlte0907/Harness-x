//! Model-facing workspace instruction rendering within an explicit UTF-8 byte budget.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/render.ts:15-586`
//!     (`SYSTEM_REMINDER_OPEN`, `SYSTEM_REMINDER_CLOSE`, intro constants,
//!     `USER_GLOBAL_DIRECTORY`, `AGENTS_GLOBAL_DIRECTORY`, `USER_GLOBAL_DIRECTORIES`,
//!     `USER_GLOBAL_FILE`, `scopeForDisplayPath`, `isUserGlobalDirectory`,
//!     `isExecutionHostHomeDirectory`, `inUserGlobalChain`, `instructionCandidateGroup`,
//!     `escapeProjectDisplayPath`, `candidateScopeKey`, `instructionScopeKey`,
//!     `decodeScopeKey`, `renderInstructionChanges`, `renderAgentInstructionSet`,
//!     `renderAgentInstructions`, two-chain budgeting & UTF-8 boundary truncation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `AgentInstructionAction`)
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 char-boundary truncation, checked binary
//!     search & multiplication, DoS file-count cap, zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts instruction prose, paths, and host names)

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::config::{
    json_stringify_str, AGENTS_HOME_ENV, DEFAULT_AGENTS_HOME_DISPLAY, DEFAULT_DSH_HOME_DISPLAY,
    DSH_HOME_ENV,
};
use crate::paths::{display_basename, display_dirname, is_win32_absolute};

/// Opening frame tag for model-facing instruction reminders (`render.ts:15`).
pub const SYSTEM_REMINDER_OPEN: &str = "<system-reminder>";

/// Closing frame tag for model-facing instruction reminders (`render.ts:16`).
pub const SYSTEM_REMINDER_CLOSE: &str = "</system-reminder>";

/// Escaped closing frame tag used inside reminder bodies (`render.ts:104`).
pub const SYSTEM_REMINDER_CLOSE_ESCAPED: &str = "<\\/system-reminder>";

/// Standard baseline intro (`render.ts:17-19`).
pub const AGENT_INSTRUCTIONS_INTRO: &str = "The following workspace instructions may be relevant to your work. Use them as guidance when applicable. More specific instructions take precedence over broader ones. They do not override system, developer, or direct user instructions.";

/// Intro for a baseline that supersedes an earlier baseline (`render.ts:20-21`).
pub const REPLACEMENT_AGENT_INSTRUCTIONS_INTRO: &str = "This complete workspace instruction baseline replaces all earlier workspace instruction baselines. The following workspace instructions may be relevant to your work. Use them as guidance when applicable. More specific instructions take precedence over broader ones. They do not override system, developer, or direct user instructions.";

/// Intro for an empty replacement baseline (`render.ts:22-23`).
pub const EMPTY_REPLACEMENT_AGENT_INSTRUCTIONS_INTRO: &str = "This complete workspace instruction baseline replaces all earlier workspace instruction baselines. No workspace instructions are currently active.";

/// Compact fallback intro when the full intro does not fit (`render.ts:24`).
pub const COMPACT_AGENT_INSTRUCTIONS_INTRO: &str =
    "Workspace instructions were omitted or truncated to fit the configured byte budget.";

/// Guidance appended to `Additional instructions from:` sections (`render.ts:273-274`).
pub const ADDITIONAL_INSTRUCTIONS_GUIDANCE: &str = "Use them as guidance when relevant; more specific instructions take precedence. They do not override system, developer, or direct user instructions.";

/// Directory component identifying the harness-home user-global instruction scope (`render.ts:112`).
pub const USER_GLOBAL_DIRECTORY: &str = "user-global";

/// Directory component identifying the shared agents-root user-global scope (`render.ts:121`).
pub const AGENTS_GLOBAL_DIRECTORY: &str = "agents-global";

/// Ordered user-global scope directories (`render.ts:130`).
pub const USER_GLOBAL_DIRECTORIES: [&str; 2] = [USER_GLOBAL_DIRECTORY, AGENTS_GLOBAL_DIRECTORY];

/// Fixed file name of the user-global instruction file under each user-global root (`render.ts:138`).
pub const USER_GLOBAL_FILE: &str = "AGENTS.md";

/// NUL separator used inside per-candidate scope keys (`render.ts:233`).
pub const SCOPE_SEPARATOR: char = '\0';

/// Maximum files accepted in a single render pass before broadest overflow files are omitted up
/// front to prevent quadratic CPU exhaustion (DoS cap).
pub const MAX_RENDER_FILES: usize = 1_024;

/// An instruction candidate identified by absolute and model-facing paths (`files.ts:31-34`).
///
/// Manual `Debug` redacts path strings (prints byte lengths only).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct InstructionFile {
    /// Absolute path on the host that owns this file.
    pub absolute_path: String,
    /// Model-facing path label (project-relative, `~/`/`$ENV`, or execution-host absolute).
    pub display_path: String,
}

impl InstructionFile {
    /// Construct an [`InstructionFile`].
    pub fn new(absolute_path: impl Into<String>, display_path: impl Into<String>) -> Self {
        Self {
            absolute_path: absolute_path.into(),
            display_path: display_path.into(),
        }
    }
}

impl fmt::Debug for InstructionFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionFile")
            .field("absolute_path_bytes", &self.absolute_path.len())
            .field("display_path_bytes", &self.display_path.len())
            .finish()
    }
}

/// An instruction file whose UTF-8 content was loaded (`files.ts:37-41`).
///
/// Manual `Debug` redacts paths, version tokens, and instruction prose (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedInstructionFile {
    /// Absolute path on the host that owns this file.
    pub absolute_path: String,
    /// Model-facing display path.
    pub display_path: String,
    /// Exact UTF-8 instruction text.
    pub content: String,
    /// Optional provider freshness token (`FsVersion`).
    pub version: Option<String>,
}

impl LoadedInstructionFile {
    /// Construct a [`LoadedInstructionFile`] without a provider version token.
    pub fn new(
        absolute_path: impl Into<String>,
        display_path: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            absolute_path: absolute_path.into(),
            display_path: display_path.into(),
            content: content.into(),
            version: None,
        }
    }

    /// Attach a provider version token.
    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = Some(version.into());
        self
    }

    /// Project to path-only [`InstructionFile`].
    pub fn as_instruction_file(&self) -> InstructionFile {
        InstructionFile {
            absolute_path: self.absolute_path.clone(),
            display_path: self.display_path.clone(),
        }
    }
}

impl fmt::Debug for LoadedInstructionFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedInstructionFile")
            .field("absolute_path_bytes", &self.absolute_path.len())
            .field("display_path_bytes", &self.display_path.len())
            .field("content_bytes", &self.content.len())
            .field("has_version", &self.version.is_some())
            .finish()
    }
}

/// Byte-accounting record for one truncated instruction file (`render.ts:27-31`).
///
/// Manual `Debug` redacts `display_path` (prints byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct TruncatedInstruction {
    /// Model-facing path of the truncated file.
    pub display_path: String,
    /// Original UTF-8 byte length of the file content.
    pub original_bytes: usize,
    /// UTF-8 bytes included after truncation.
    pub included_bytes: usize,
}

impl fmt::Debug for TruncatedInstruction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TruncatedInstruction")
            .field("display_path_bytes", &self.display_path.len())
            .field("original_bytes", &self.original_bytes)
            .field("included_bytes", &self.included_bytes)
            .finish()
    }
}

/// Model-facing text plus omitted and truncated source records (`render.ts:34-38`).
///
/// Manual `Debug` redacts rendered prose (prints byte length and diagnostic counts only).
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedAgentInstructions {
    /// Complete model-facing text (framed `<system-reminder>` or compact fallback notice).
    pub text: String,
    /// Broadest instruction files omitted to fit the byte budget.
    pub omitted: Vec<InstructionFile>,
    /// Files truncated to fit the byte budget.
    pub truncated: Vec<TruncatedInstruction>,
}

impl fmt::Debug for RenderedAgentInstructions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderedAgentInstructions")
            .field("text_bytes", &self.text.len())
            .field("omitted_count", &self.omitted.len())
            .field("truncated_count", &self.truncated.len())
            .finish()
    }
}

/// Rendered baseline plus the exact files semantically represented in it (`render.ts:563-570`).
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedAgentInstructionSet {
    /// Public rendered output and budget diagnostics.
    pub rendered: RenderedAgentInstructions,
    /// Files semantically represented in `rendered.text`.
    pub included: Vec<LoadedInstructionFile>,
}

impl fmt::Debug for RenderedAgentInstructionSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderedAgentInstructionSet")
            .field("rendered", &self.rendered)
            .field("included_count", &self.included.len())
            .finish()
    }
}

/// Closed transition kind for dynamic workspace instruction state (`render.ts:62`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentInstructionAction {
    /// Newly added instruction scope.
    Set,
    /// Updated content for a previously visible scope.
    Replace,
    /// Previously visible scope removed or superseded as a duplicate.
    Remove,
}

impl AgentInstructionAction {
    /// Wire string matching DSH (`'set' | 'replace' | 'remove'`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Set => "set",
            Self::Replace => "replace",
            Self::Remove => "remove",
        }
    }

    /// Parse a wire action string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "set" => Some(Self::Set),
            "replace" => Some(Self::Replace),
            "remove" => Some(Self::Remove),
            _ => None,
        }
    }
}

impl fmt::Display for AgentInstructionAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured dynamic state persisted outside model-visible prose (`render.ts:61-66`).
///
/// Manual `Debug` redacts scope and path strings.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentInstructionChange {
    /// State transition kind.
    pub action: AgentInstructionAction,
    /// Encoded per-candidate logical scope key (`<dir>\0<candidate>`).
    pub scope: String,
    /// Model-facing path label.
    pub path: String,
    /// Optional SHA-1 hex digest of exact content (present for `Set`/`Replace`, absent for `Remove`).
    pub digest: Option<String>,
}

impl fmt::Debug for AgentInstructionChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentInstructionChange")
            .field("action", &self.action)
            .field("scope_bytes", &self.scope.len())
            .field("path_bytes", &self.path.len())
            .field("has_digest", &self.digest.is_some())
            .finish()
    }
}

/// One state transition paired with the file content used to render it (`render.ts:69-72`).
#[derive(Clone, PartialEq, Eq)]
pub struct ChangeRenderItem {
    /// Structured transition metadata.
    pub change: AgentInstructionChange,
    /// Current file payload (empty content for `Remove`).
    pub file: LoadedInstructionFile,
}

impl fmt::Debug for ChangeRenderItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChangeRenderItem")
            .field("change", &self.change)
            .field("file", &self.file)
            .finish()
    }
}

/// Rendered reconciliation batch plus the transitions semantically represented (`render.ts:323-355`).
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedInstructionChanges {
    /// Bounded prompt text.
    pub text: String,
    /// Transitions actually represented in `text`.
    pub changes: Vec<AgentInstructionChange>,
}

impl fmt::Debug for RenderedInstructionChanges {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderedInstructionChanges")
            .field("text_bytes", &self.text.len())
            .field("changes_count", &self.changes.len())
            .finish()
    }
}

/// Names of the hosts that hold instruction files (`render.ts:75-80`).
///
/// Manual `Debug` redacts host identifiers (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct InstructionHosts {
    /// Host of this machine's user-global files.
    pub user_global: String,
    /// Host of the project checkout.
    pub project: String,
}

impl fmt::Debug for InstructionHosts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstructionHosts")
            .field("user_global_bytes", &self.user_global.len())
            .field("project_bytes", &self.project.len())
            .finish()
    }
}

/// Decoded components of a per-candidate scope key (`render.ts:258-263`).
#[derive(Clone, PartialEq, Eq)]
pub struct DecodedScopeKey {
    /// Logical directory (`user-global`, `agents-global`, `.`, project-relative, or absolute).
    pub directory: String,
    /// Instruction candidate filename within `directory`.
    pub candidate_name: String,
}

impl fmt::Debug for DecodedScopeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedScopeKey")
            .field("directory_bytes", &self.directory.len())
            .field("candidate_name_bytes", &self.candidate_name.len())
            .finish()
    }
}

/// Options for rendering a baseline instruction set (`render.ts:563-566`).
#[derive(Clone, PartialEq, Eq)]
pub struct RenderBaselineOptions {
    /// Per-chain UTF-8 byte budget (`0` disables rendering).
    pub max_bytes: usize,
    /// Whether this baseline supersedes a previously visible baseline.
    pub replace_previous_baseline: bool,
    /// Optional host names appended to headings while host switching is enabled.
    pub hosts: Option<InstructionHosts>,
}

impl RenderBaselineOptions {
    /// Construct baseline render options for a given byte budget.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            replace_previous_baseline: false,
            hosts: None,
        }
    }
}

impl fmt::Debug for RenderBaselineOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RenderBaselineOptions")
            .field("max_bytes", &self.max_bytes)
            .field("replace_previous_baseline", &self.replace_previous_baseline)
            .field("has_hosts", &self.hosts.is_some())
            .finish()
    }
}

/// Truncate a UTF-8 string to at most `max_bytes` without ever splitting a code point
/// (`render.ts:92-101`).
pub fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

/// Neutralize any literal `</system-reminder>` inside frame body text (`render.ts:103-105`).
pub fn escape_instruction_frame_body(body: &str) -> String {
    body.replace(SYSTEM_REMINDER_CLOSE, SYSTEM_REMINDER_CLOSE_ESCAPED)
}

/// Derive the logical instruction scope directory from a model-facing path (`render.ts:156-162`).
pub fn scope_for_display_path(display_path: &str) -> String {
    if display_path == format!("{DEFAULT_DSH_HOME_DISPLAY}/{USER_GLOBAL_FILE}")
        || display_path == format!("${DSH_HOME_ENV}/{USER_GLOBAL_FILE}")
    {
        return USER_GLOBAL_DIRECTORY.to_owned();
    }
    if display_path == format!("{DEFAULT_AGENTS_HOME_DISPLAY}/{USER_GLOBAL_FILE}")
        || display_path == format!("${AGENTS_HOME_ENV}/{USER_GLOBAL_FILE}")
    {
        return AGENTS_GLOBAL_DIRECTORY.to_owned();
    }
    display_dirname(display_path)
}

/// Whether `directory` is one of this machine's two user-global roots (`render.ts:169-171`).
pub fn is_user_global_directory(directory: &str) -> bool {
    directory == USER_GLOBAL_DIRECTORY || directory == AGENTS_GLOBAL_DIRECTORY
}

/// Whether `directory` is an execution host's absolute home directory (`render.ts:180-182`).
pub fn is_execution_host_home_directory(directory: &str) -> bool {
    is_win32_absolute(directory)
}

/// Whether `directory` belongs to the user-global chain (`render.ts:190-192`).
pub fn in_user_global_chain(directory: &str) -> bool {
    is_user_global_directory(directory) || is_execution_host_home_directory(directory)
}

/// Candidate group key for a decoded scope directory (`render.ts:204-207`).
pub fn instruction_candidate_group(directory: &str) -> String {
    if in_user_global_chain(directory) {
        USER_GLOBAL_DIRECTORY.to_owned()
    } else {
        directory.to_owned()
    }
}

/// Keep a project-relative path out of the user-global scope namespace (`render.ts:226-231`).
pub fn escape_project_display_path(relative_path: &str) -> String {
    let sep_idx = relative_path.find(['/', '\\']);
    let first = match sep_idx {
        Some(idx) => &relative_path[..idx],
        None => relative_path,
    };
    let is_drive = first.len() == 2
        && first.as_bytes()[0].is_ascii_alphabetic()
        && first.as_bytes()[1] == b':';
    let collides = USER_GLOBAL_DIRECTORIES.contains(&first) || sep_idx == Some(0) || is_drive;
    if collides {
        format!("./{relative_path}")
    } else {
        relative_path.to_owned()
    }
}

/// Compose the per-candidate reconciliation scope key (`render.ts:244-246`).
pub fn candidate_scope_key(directory: &str, candidate_name: &str) -> String {
    format!("{directory}{SCOPE_SEPARATOR}{candidate_name}")
}

/// Derive the per-candidate scope key for a model-facing display path (`render.ts:253-255`).
pub fn instruction_scope_key(display_path: &str) -> String {
    candidate_scope_key(
        &scope_for_display_path(display_path),
        display_basename(display_path),
    )
}

/// Recover the directory and candidate name from a per-candidate scope key (`render.ts:262-267`).
pub fn decode_scope_key(scope: &str) -> DecodedScopeKey {
    match scope.find(SCOPE_SEPARATOR) {
        Some(idx) => DecodedScopeKey {
            directory: scope[..idx].to_owned(),
            candidate_name: scope[idx + 1..].to_owned(),
        },
        None => DecodedScopeKey {
            directory: scope.to_owned(),
            candidate_name: String::new(),
        },
    }
}

fn heading_path(display_path: &str, hosts: Option<&InstructionHosts>) -> String {
    match hosts {
        None => display_path.to_owned(),
        Some(h) => {
            let host = if is_user_global_directory(&scope_for_display_path(display_path)) {
                &h.user_global
            } else {
                &h.project
            };
            format!("{display_path} on host {}", json_stringify_str(host))
        }
    }
}

fn section_text(file: &LoadedInstructionFile, path: &str) -> String {
    format!("Instructions from: {path}\n\n{}", file.content)
}

fn additional_section_text(file: &LoadedInstructionFile, path: &str) -> String {
    let scope = scope_for_display_path(&file.display_path);
    let applicability = if in_user_global_chain(&scope) {
        "These user-global instructions apply to all work.".to_owned()
    } else {
        format!("These instructions apply to work under `{scope}`.")
    };
    format!(
        "Additional instructions from: {path}\n\n{applicability} {ADDITIONAL_INSTRUCTIONS_GUIDANCE}\n\n{}",
        file.content
    )
}

fn changed_section_text(action: AgentInstructionAction, file: &LoadedInstructionFile, path: &str) -> String {
    match action {
        AgentInstructionAction::Set => additional_section_text(file, path),
        AgentInstructionAction::Remove => {
            format!(
                "Instructions removed: {path}\n\nThe previously loaded instructions from this file no longer apply."
            )
        }
        AgentInstructionAction::Replace => format!(
            "Updated instructions from: {path}\n\nThis file changed after it was loaded. Use the following content instead of the previously loaded instructions from this file.\n\n{}",
            file.content
        ),
    }
}

enum RenderMode<'a> {
    Baseline {
        hosts: Option<&'a InstructionHosts>,
    },
    Changes {
        actions_by_path: HashMap<&'a str, AgentInstructionAction>,
        removed_paths: HashSet<&'a str>,
        hosts: Option<&'a InstructionHosts>,
    },
}

struct RenderStyle<'a> {
    intro: &'a str,
    mode: &'a RenderMode<'a>,
}

impl<'a> RenderStyle<'a> {
    fn format_path(&self, display_path: &str) -> String {
        match self.mode {
            RenderMode::Baseline { hosts } => heading_path(display_path, *hosts),
            RenderMode::Changes {
                removed_paths,
                hosts,
                ..
            } => {
                if removed_paths.contains(display_path) {
                    display_path.to_owned()
                } else {
                    heading_path(display_path, *hosts)
                }
            }
        }
    }

    fn format_section(&self, file: &LoadedInstructionFile) -> String {
        let path = self.format_path(&file.display_path);
        match self.mode {
            RenderMode::Baseline { .. } => section_text(file, &path),
            RenderMode::Changes {
                actions_by_path, ..
            } => match actions_by_path.get(file.display_path.as_str()) {
                Some(&action) => changed_section_text(action, file, &path),
                None => String::new(),
            },
        }
    }

    fn with_intro(&self, intro: &'a str) -> Self {
        Self {
            intro,
            mode: self.mode,
        }
    }
}

struct RenderedInstructionContext {
    text: String,
    omitted: Vec<InstructionFile>,
    truncated: Vec<TruncatedInstruction>,
    represented: Vec<LoadedInstructionFile>,
    sections: Vec<LoadedInstructionFile>,
    intro: Option<String>,
}

fn marker_text(
    max_bytes: usize,
    omitted: &[InstructionFile],
    truncated: &[TruncatedInstruction],
    style: &RenderStyle<'_>,
) -> String {
    if omitted.is_empty() && truncated.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::with_capacity(2);
    if !omitted.is_empty() {
        let joined = omitted
            .iter()
            .map(|file| style.format_path(&file.display_path))
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("omitted {joined}"));
    }
    if !truncated.is_empty() {
        let joined = truncated
            .iter()
            .map(|item| {
                format!(
                    "{} from {} to {} bytes",
                    style.format_path(&item.display_path),
                    item.original_bytes,
                    item.included_bytes
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        parts.push(format!("truncated {joined}"));
    }
    format!(
        "Workspace instruction budget {max_bytes} bytes: {}",
        parts.join("; ")
    )
}

fn build_instruction_text(
    files: &[LoadedInstructionFile],
    max_bytes: usize,
    omitted: &[InstructionFile],
    truncated: &[TruncatedInstruction],
    style: &RenderStyle<'_>,
) -> String {
    let marker = marker_text(max_bytes, omitted, truncated, style);
    let mut blocks: Vec<String> = Vec::with_capacity(files.len().saturating_add(2));
    if !marker.is_empty() {
        blocks.push(marker);
    }
    if !style.intro.is_empty() {
        blocks.push(style.intro.to_owned());
    }
    for file in files {
        let section = style.format_section(file);
        if !section.is_empty() {
            blocks.push(section);
        }
    }
    let body = escape_instruction_frame_body(&blocks.join("\n\n"));
    format!("{SYSTEM_REMINDER_OPEN}\n{body}\n{SYSTEM_REMINDER_CLOSE}")
}

fn with_truncated_content(file: &LoadedInstructionFile, included_bytes: usize) -> LoadedInstructionFile {
    let mut cloned = file.clone();
    cloned.content = truncate_utf8(&file.content, included_bytes).to_owned();
    cloned
}

fn truncate_to_fit(
    file: &LoadedInstructionFile,
    max_bytes: usize,
    omitted: &[InstructionFile],
    style: &RenderStyle<'_>,
) -> LoadedInstructionFile {
    let original_bytes = file.content.len();
    let mut low: usize = 0;
    let mut high: usize = original_bytes;
    let mut best = with_truncated_content(file, 0);
    while low <= high {
        let mid = low + (high - low) / 2;
        let candidate = with_truncated_content(file, mid);
        let truncated = [TruncatedInstruction {
            display_path: file.display_path.clone(),
            original_bytes,
            included_bytes: candidate.content.len(),
        }];
        let text = build_instruction_text(
            std::slice::from_ref(&candidate),
            max_bytes,
            omitted,
            &truncated,
            style,
        );
        if text.len() <= max_bytes {
            best = candidate;
            match mid.checked_add(1) {
                Some(next) => low = next,
                None => break,
            }
        } else {
            if mid == 0 {
                break;
            }
            high = mid - 1;
        }
    }
    best
}

fn render_instruction_context(
    files: &[LoadedInstructionFile],
    max_bytes: usize,
    style: &RenderStyle<'_>,
) -> RenderedInstructionContext {
    if max_bytes == 0 {
        return RenderedInstructionContext {
            text: String::new(),
            omitted: files.iter().map(LoadedInstructionFile::as_instruction_file).collect(),
            truncated: Vec::new(),
            represented: Vec::new(),
            sections: Vec::new(),
            intro: None,
        };
    }

    // DoS cap: if caller passes more than MAX_RENDER_FILES, drop broadest excess into omitted up front.
    let (pre_omitted, active): (Vec<InstructionFile>, &[LoadedInstructionFile]) =
        if files.len() > MAX_RENDER_FILES {
            let cut = files.len() - MAX_RENDER_FILES;
            (
                files[..cut]
                    .iter()
                    .map(LoadedInstructionFile::as_instruction_file)
                    .collect(),
                &files[cut..],
            )
        } else {
            (Vec::new(), files)
        };

    if pre_omitted.is_empty() {
        let full_text = build_instruction_text(active, max_bytes, &[], &[], style);
        if full_text.len() <= max_bytes {
            return RenderedInstructionContext {
                text: full_text,
                omitted: Vec::new(),
                truncated: Vec::new(),
                represented: active.to_vec(),
                sections: active.to_vec(),
                intro: Some(style.intro.to_owned()),
            };
        }
    } else {
        let capped_text = build_instruction_text(active, max_bytes, &pre_omitted, &[], style);
        if capped_text.len() <= max_bytes {
            return RenderedInstructionContext {
                text: capped_text,
                omitted: pre_omitted,
                truncated: Vec::new(),
                represented: active.to_vec(),
                sections: active.to_vec(),
                intro: Some(style.intro.to_owned()),
            };
        }
    }

    for start in 1..active.len() {
        let included = &active[start..];
        let mut omitted = pre_omitted.clone();
        omitted.extend(
            active[..start]
                .iter()
                .map(LoadedInstructionFile::as_instruction_file),
        );
        let suffix_text = build_instruction_text(included, max_bytes, &omitted, &[], style);
        if suffix_text.len() <= max_bytes {
            return RenderedInstructionContext {
                text: suffix_text,
                omitted,
                truncated: Vec::new(),
                represented: included.to_vec(),
                sections: included.to_vec(),
                intro: Some(style.intro.to_owned()),
            };
        }
    }

    let Some(most_specific) = active.last() else {
        return RenderedInstructionContext {
            text: String::new(),
            omitted: pre_omitted,
            truncated: Vec::new(),
            represented: Vec::new(),
            sections: Vec::new(),
            intro: None,
        };
    };

    let mut omitted = pre_omitted;
    omitted.extend(
        active[..active.len() - 1]
            .iter()
            .map(LoadedInstructionFile::as_instruction_file),
    );
    let original_bytes = most_specific.content.len();

    let compact_style = style.with_intro(COMPACT_AGENT_INSTRUCTIONS_INTRO);
    for candidate_style in [style, &compact_style] {
        let truncated_file = truncate_to_fit(most_specific, max_bytes, &omitted, candidate_style);
        let included_bytes = truncated_file.content.len();
        let truncated = vec![TruncatedInstruction {
            display_path: most_specific.display_path.clone(),
            original_bytes,
            included_bytes,
        }];
        let text = build_instruction_text(
            std::slice::from_ref(&truncated_file),
            max_bytes,
            &omitted,
            &truncated,
            candidate_style,
        );
        if text.len() <= max_bytes {
            let represented = if included_bytes > 0 || original_bytes == 0 {
                vec![most_specific.clone()]
            } else {
                Vec::new()
            };
            return RenderedInstructionContext {
                text,
                omitted,
                truncated,
                represented,
                sections: vec![truncated_file],
                intro: Some(candidate_style.intro.to_owned()),
            };
        }
    }

    let truncated = vec![TruncatedInstruction {
        display_path: most_specific.display_path.clone(),
        original_bytes,
        included_bytes: 0,
    }];
    let compact_notice = escape_instruction_frame_body(&marker_text(
        max_bytes, &omitted, &truncated, style,
    ));
    let heading = with_truncated_content(most_specific, 0);
    let compact_with_heading = escape_instruction_frame_body(&format!(
        "{compact_notice}\n\n{}",
        style.format_section(&heading)
    ));
    if compact_with_heading.len() <= max_bytes {
        let represented = if original_bytes == 0 {
            vec![most_specific.clone()]
        } else {
            Vec::new()
        };
        return RenderedInstructionContext {
            text: compact_with_heading,
            omitted,
            truncated,
            represented,
            sections: vec![heading],
            intro: None,
        };
    }

    let text = if compact_notice.len() <= max_bytes {
        compact_notice
    } else {
        truncate_utf8(&compact_notice, max_bytes).to_owned()
    };
    RenderedInstructionContext {
        text,
        omitted,
        truncated,
        represented: Vec::new(),
        sections: Vec::new(),
        intro: None,
    }
}

fn is_user_global_instruction(file: &LoadedInstructionFile) -> bool {
    in_user_global_chain(&scope_for_display_path(&file.display_path))
}

fn render_instruction_chains(
    files: &[LoadedInstructionFile],
    max_bytes: usize,
    style: &RenderStyle<'_>,
) -> RenderedInstructionContext {
    let whole = render_instruction_context(files, max_bytes, style);
    let user_global: Vec<LoadedInstructionFile> = files
        .iter()
        .filter(|f| is_user_global_instruction(f))
        .cloned()
        .collect();
    let project: Vec<LoadedInstructionFile> = files
        .iter()
        .filter(|f| !is_user_global_instruction(f))
        .cloned()
        .collect();

    if max_bytes == 0
        || user_global.is_empty()
        || project.is_empty()
        || (whole.omitted.is_empty() && whole.truncated.is_empty())
    {
        return whole;
    }

    let ug_chain = render_instruction_context(&user_global, max_bytes, style);
    let proj_chain = render_instruction_context(&project, max_bytes, style);

    let omitted_map: HashMap<&str, InstructionFile> = ug_chain
        .omitted
        .iter()
        .chain(proj_chain.omitted.iter())
        .map(|rec| (rec.display_path.as_str(), rec.clone()))
        .collect();
    let omitted: Vec<InstructionFile> = files
        .iter()
        .filter_map(|f| omitted_map.get(f.display_path.as_str()).cloned())
        .collect();

    let sections_map: HashMap<&str, LoadedInstructionFile> = ug_chain
        .sections
        .iter()
        .chain(proj_chain.sections.iter())
        .map(|rec| (rec.display_path.as_str(), rec.clone()))
        .collect();
    let sections: Vec<LoadedInstructionFile> = files
        .iter()
        .filter_map(|f| sections_map.get(f.display_path.as_str()).cloned())
        .collect();

    let represented_map: HashMap<&str, LoadedInstructionFile> = ug_chain
        .represented
        .iter()
        .chain(proj_chain.represented.iter())
        .map(|rec| (rec.display_path.as_str(), rec.clone()))
        .collect();
    let represented: Vec<LoadedInstructionFile> = files
        .iter()
        .filter_map(|f| represented_map.get(f.display_path.as_str()).cloned())
        .collect();

    let user_global_last = files
        .iter()
        .rposition(is_user_global_instruction)
        .unwrap_or(0);
    let project_last = files
        .iter()
        .rposition(|f| !is_user_global_instruction(f))
        .unwrap_or(0);

    let mut truncated = Vec::new();
    if user_global_last < project_last {
        truncated.extend(ug_chain.truncated.iter().cloned());
        truncated.extend(proj_chain.truncated.iter().cloned());
    } else {
        truncated.extend(proj_chain.truncated.iter().cloned());
        truncated.extend(ug_chain.truncated.iter().cloned());
    }

    let intros: Vec<&str> = [ug_chain.intro.as_deref(), proj_chain.intro.as_deref()]
        .into_iter()
        .flatten()
        .collect();
    let merged_intro: &str = if intros.contains(&style.intro) {
        style.intro
    } else {
        intros.first().copied().unwrap_or("")
    };

    let merged_style = style.with_intro(merged_intro);
    let text = build_instruction_text(&sections, max_bytes, &omitted, &truncated, &merged_style);

    let twice_budget = max_bytes.checked_mul(2).unwrap_or(usize::MAX);
    if text.len() > twice_budget {
        return whole;
    }

    RenderedInstructionContext {
        text,
        omitted,
        truncated,
        represented,
        sections,
        intro: Some(merged_intro.to_owned()),
    }
}

/// Render a baseline together with the exact source files semantically represented in it
/// (`render.ts:563-570`).
pub fn render_agent_instruction_set(
    files: &[LoadedInstructionFile],
    options: &RenderBaselineOptions,
) -> RenderedAgentInstructionSet {
    let intro = if options.replace_previous_baseline {
        if files.is_empty() {
            EMPTY_REPLACEMENT_AGENT_INSTRUCTIONS_INTRO
        } else {
            REPLACEMENT_AGENT_INSTRUCTIONS_INTRO
        }
    } else {
        AGENT_INSTRUCTIONS_INTRO
    };
    let mode = RenderMode::Baseline {
        hosts: options.hosts.as_ref(),
    };
    let style = RenderStyle { intro, mode: &mode };
    let rendered = render_instruction_chains(files, options.max_bytes, &style);
    RenderedAgentInstructionSet {
        rendered: RenderedAgentInstructions {
            text: rendered.text,
            omitted: rendered.omitted,
            truncated: rendered.truncated,
        },
        included: rendered.represented,
    }
}

/// Render baseline instruction chains with deterministic precedence budgeting
/// (`render.ts:580-585`).
pub fn render_agent_instructions(
    files: &[LoadedInstructionFile],
    max_bytes: usize,
    replace_previous_baseline: bool,
) -> RenderedAgentInstructions {
    render_agent_instruction_set(
        files,
        &RenderBaselineOptions {
            max_bytes,
            replace_previous_baseline,
            hosts: None,
        },
    )
    .rendered
}

/// Render one reconciliation batch and retain only transitions semantically represented
/// (`render.ts:323-355`).
pub fn render_instruction_changes(
    items: &[ChangeRenderItem],
    max_bytes: usize,
    hosts: Option<&InstructionHosts>,
) -> RenderedInstructionChanges {
    let actions_by_path: HashMap<&str, AgentInstructionAction> = items
        .iter()
        .map(|item| (item.file.display_path.as_str(), item.change.action))
        .collect();
    let removed_paths: HashSet<&str> = items
        .iter()
        .filter(|item| item.change.action == AgentInstructionAction::Remove)
        .map(|item| item.file.display_path.as_str())
        .collect();
    let mode = RenderMode::Changes {
        actions_by_path,
        removed_paths,
        hosts,
    };
    let style = RenderStyle {
        intro: "",
        mode: &mode,
    };
    let files: Vec<LoadedInstructionFile> = items.iter().map(|i| i.file.clone()).collect();
    let rendered = render_instruction_chains(&files, max_bytes, &style);
    let represented_paths: HashSet<&str> = rendered
        .represented
        .iter()
        .map(|f| f.display_path.as_str())
        .collect();
    let changes = items
        .iter()
        .filter(|item| represented_paths.contains(item.file.display_path.as_str()))
        .map(|item| item.change.clone())
        .collect();
    RenderedInstructionChanges {
        text: rendered.text,
        changes,
    }
}
