//! `harness-workspace` — Pure-`std` DeepSeek workspace pure logic:
//! platform-injected fully qualified path checks & default workspace titles,
//! breadth-first subagent/side deletion-set traversal, durable spec record
//! validation & bounded JSON decoding (`environmentRecord`, `workspaceRecord`,
//! `directoryWorkspaceRecord`, `storedWorkspaceRecord`), and workspace domain
//! state/spec constants.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/workspace/workspace/src/paths.ts:17-40`
//!     (`fullyQualifiedWorkspacePath`, `defaultWorkspaceTitle`)
//!   - `upstream/dsh/packages/workspace/workspace/src/deletion.ts:17-33`
//!     (`collectDeletionSet` BFS following only `origin = 'subagent' | 'side'`)
//!   - `upstream/dsh/packages/workspace/workspace/src/spec.ts:15-142`
//!     (`environmentResource`, `environmentRecord`, `workspaceRecord`,
//!     `directoryWorkspaceRecord`, `storedWorkspaceRecord` current-first union,
//!     `workspacePendingMutation`, `workspaceDomainState`, `workspaceDomainSpec`)
//!   - `upstream/dsh/packages/workspace/workspace/src/types.ts:16-63,154-169`
//!     (`WorkspaceId`, `EnvironmentId`, `DirectoryResource`,
//!     `EnvironmentResource`, `Environment`, `SessionActivityItem`,
//!     `SessionActivity`)
//!   - `upstream/dsh/packages/core/session/src/types.ts:155`
//!     (`SessionOrigin = 'subagent' | 'side' | 'rewind'`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Env/Process/Net/Clock IO; platform strings and records
//!     are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for
//!     [`EnvironmentResource`], [`StoredWorkspaceRecord`],
//!     [`WorkspacePendingMutation`], [`SessionOrigin`])
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 caps [`MAX_PATH_BYTES`],
//!     [`MAX_TITLE_BYTES`], [`MAX_ID_BYTES`], [`MAX_TIMESTAMP_BYTES`],
//!     [`MAX_ENVIRONMENT_RESOURCES`], [`MAX_SESSION_IDS`], [`MAX_WORKSPACES`],
//!     [`MAX_DELETION_HEADERS`], [`MAX_RECORD_JSON_BYTES`], [`MAX_JSON_DEPTH`],
//!     [`MAX_JSON_NODES`]; checked arithmetic; zero panics on public APIs;
//!     structured five-field error per `AGENTS.md` §6)
//!   - Filesystem paths and titles never enter `Debug` (byte lengths only) or
//!     error fields.
//! - **Known differences** (`docs/tasks/M2-batch28.yaml`):
//!   - `realpathNormalize` (`paths.ts:53-58`), `WorkspaceRegistry`, `Workspace`
//!     entity methods, `EnvironmentStore` filesystem checks, storage domain
//!     opening, and Cordis plugin wiring are deferred to the host batch.
//!   - [`WorkspaceId`] and [`EnvironmentId`] validate non-empty UTF-8 strings
//!     bounded by [`MAX_ID_BYTES`] at construction (matching
//!     `harness_types::SessionId`), whereas DSH `brandString` is a compile-time
//!     brand.
//!   - Bar v2 caps reject oversized paths, JSON records, resource lists,
//!     session/workspace lists, and deletion header slices fail-closed instead
//!     of scanning unboundedly.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fmt;

use harness_caps::Cap;
use harness_types::{
    parse_json_with_limits, ErrorCode, HarnessError, JsonLimits, JsonValue, SessionId,
};

/// Durable workspace domain name (`spec.ts:131`).
pub const WORKSPACE_DOMAIN_NAME: &str = "workspace";
/// Current workspace domain schema version (`spec.ts:132`).
pub const WORKSPACE_DOMAIN_VERSION: u32 = 3;
/// Older domain versions accepted and rewritten at startup (`spec.ts:133`).
pub const WORKSPACE_DOMAIN_COMPATIBLE_VERSIONS: [u32; 1] = [2];
/// Workspaces table name (`spec.ts:139`).
pub const WORKSPACE_TABLE_WORKSPACES: &str = "workspaces";
/// Environments table name (`spec.ts:140`).
pub const WORKSPACE_TABLE_ENVIRONMENTS: &str = "environments";

/// Bar v2 cap on UTF-8 bytes accepted in a workspace/environment path.
pub const MAX_PATH_BYTES: usize = 32_768;
/// Bar v2 cap on UTF-8 bytes accepted in a workspace display title.
pub const MAX_TITLE_BYTES: usize = 4_096;
/// Bar v2 cap on UTF-8 bytes accepted in a branded workspace/environment/session id.
pub const MAX_ID_BYTES: usize = 512;
/// Bar v2 cap on UTF-8 bytes accepted in an ISO-8601 timestamp string.
pub const MAX_TIMESTAMP_BYTES: usize = 128;
/// Bar v2 cap on directory resources in one environment record.
pub const MAX_ENVIRONMENT_RESOURCES: usize = 256;
/// Bar v2 cap on session ids in one workspace record or domain state list.
pub const MAX_SESSION_IDS: usize = 100_000;
/// Bar v2 cap on workspace ids in domain state.
pub const MAX_WORKSPACES: usize = 10_000;
/// Bar v2 cap on input headers scanned by [`collect_deletion_set`].
pub const MAX_DELETION_HEADERS: usize = 100_000;
/// Bar v2 cap on JSON bytes accepted by record/domain-state parsers.
pub const MAX_RECORD_JSON_BYTES: usize = 262_144;
/// Bar v2 cap on JSON container nesting depth for workspace records.
pub const MAX_JSON_DEPTH: usize = 16;
/// Bar v2 cap on JSON nodes parsed from one workspace record or domain state.
pub const MAX_JSON_NODES: usize = 65_536;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WorkspaceErrorCode {
    /// Identifier was empty or exceeded [`MAX_ID_BYTES`].
    InvalidId,
    /// Input exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Collection exceeded a Bar v2 count cap.
    CapacityExceeded,
    /// JSON document failed syntax or depth/node/byte limits.
    InvalidJson,
    /// Durable record or domain state violated its schema (`spec.ts:27-116`).
    InvalidRecord,
}

impl WorkspaceErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidId => "INVALID_ID",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::CapacityExceeded => "CAPACITY_EXCEEDED",
            Self::InvalidJson => "INVALID_JSON",
            Self::InvalidRecord => "INVALID_RECORD",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_ID" => Some(Self::InvalidId),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "CAPACITY_EXCEEDED" => Some(Self::CapacityExceeded),
            "INVALID_JSON" => Some(Self::InvalidJson),
            "INVALID_RECORD" => Some(Self::InvalidRecord),
            _ => None,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidId => "supply a non-empty identifier within MAX_ID_BYTES",
            Self::InputTooLarge => "bound workspace path/title/JSON input within Bar v2 byte caps",
            Self::CapacityExceeded => "bound workspace collection lengths within Bar v2 count caps",
            Self::InvalidJson => "supply valid RFC-8259 JSON within depth, node, and byte bounds",
            Self::InvalidRecord => "ensure record matches workspace spec.ts v2/v3 schema invariants",
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries raw paths or
/// workspace titles.
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceError {
    /// Machine-routable failure class.
    pub code: WorkspaceErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (counts/lengths/types only).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl WorkspaceError {
    fn new(
        code: WorkspaceErrorCode,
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
        let code = match self.code {
            WorkspaceErrorCode::InvalidId => ErrorCode::InvalidId,
            WorkspaceErrorCode::InvalidRecord => ErrorCode::CorruptLog,
            _ => ErrorCode::InvalidInput,
        };
        HarnessError::new(code, self.expected, self.found, self.location, self.fix_hint)
    }
}

impl fmt::Debug for WorkspaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for WorkspaceError {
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

impl std::error::Error for WorkspaceError {}

// ---------------------------------------------------------------------------
// Branded identifiers & public vocabulary (`types.ts:16-63,154-169`)
// ---------------------------------------------------------------------------

/// Identifies one workspace record (`types.ts:16`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkspaceId(String);

impl WorkspaceId {
    /// Construct a validated workspace id (non-empty, `<= MAX_ID_BYTES`).
    pub fn new(raw: impl Into<String>) -> Result<Self, WorkspaceError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidId,
                "non-empty WorkspaceId",
                "len=0",
                "harness-workspace::WorkspaceId::new (types.ts:16)",
            ));
        }
        if value.len() > MAX_ID_BYTES {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidId,
                format!("WorkspaceId <= {MAX_ID_BYTES} bytes"),
                format!("len={}", value.len()),
                "harness-workspace::WorkspaceId::new (types.ts:16)",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for WorkspaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identifies one environment (`types.ts:19`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvironmentId(String);

impl EnvironmentId {
    /// Construct a validated environment id (non-empty, `<= MAX_ID_BYTES`).
    pub fn new(raw: impl Into<String>) -> Result<Self, WorkspaceError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidId,
                "non-empty EnvironmentId",
                "len=0",
                "harness-workspace::EnvironmentId::new (types.ts:19)",
            ));
        }
        if value.len() > MAX_ID_BYTES {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidId,
                format!("EnvironmentId <= {MAX_ID_BYTES} bytes"),
                format!("len={}", value.len()),
                "harness-workspace::EnvironmentId::new (types.ts:19)",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying id string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for EnvironmentId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A directory of an environment (`types.ts:25-30`, `spec.ts:27`).
///
/// `Debug` redacts `path` (byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryResource {
    /// Physical absolute directory path.
    pub path: String,
}

impl DirectoryResource {
    /// Wire discriminant of a directory resource (`types.ts:27`, `spec.ts:27`).
    pub const KIND: &'static str = "dir";
}

impl fmt::Debug for DirectoryResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryResource")
            .field("kind", &Self::KIND)
            .field("path_len", &self.path.len())
            .finish()
    }
}

/// One resource of an environment, discriminated by `kind` (`types.ts:37`, `spec.ts:27`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvironmentResource {
    /// Directory resource (`kind: 'dir'`).
    Dir(DirectoryResource),
}

impl EnvironmentResource {
    /// Construct a directory resource.
    pub fn dir(path: impl Into<String>) -> Self {
        Self::Dir(DirectoryResource { path: path.into() })
    }

    /// Wire discriminant string (`"dir"`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Dir(_) => DirectoryResource::KIND,
        }
    }

    /// Borrow the directory path.
    pub fn path(&self) -> &str {
        match self {
            Self::Dir(d) => &d.path,
        }
    }
}

/// One environment snapshot (`types.ts:47-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// Stable environment id.
    pub id: EnvironmentId,
    /// Non-empty ordered list of resources; first is the main directory.
    pub resources: Vec<EnvironmentResource>,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// ISO-8601 last-update timestamp.
    pub updated_at: String,
}

impl Environment {
    /// Return the main directory path (first resource), or `None` if empty
    /// (`types.ts:53,90`).
    pub fn main_directory(&self) -> Option<&str> {
        self.resources.first().map(EnvironmentResource::path)
    }
}

/// One active item of an activity family (`types.ts:154-159`).
///
/// `Debug` redacts `label` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionActivityItem {
    /// Family-specific identity (session id, job id, or schedule id).
    pub id: String,
    /// Optional display label.
    pub label: Option<String>,
}

impl fmt::Debug for SessionActivityItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionActivityItem")
            .field("id", &self.id)
            .field("label_len", &self.label.as_ref().map(String::len))
            .finish()
    }
}

/// One reason a session counts as active for archive admission (`types.ts:165-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionActivity {
    /// Activity family key (e.g. `"turn"`, `"job"`, `"subagent"`, `"schedule"`).
    pub kind: String,
    /// Active items for families with per-item identity.
    pub items: Option<Vec<SessionActivityItem>>,
}

// ---------------------------------------------------------------------------
// Path canonicalization pure helpers (`paths.ts:17-40`)
// ---------------------------------------------------------------------------

const fn is_win32_sep(b: u8) -> bool {
    b == b'\\' || b == b'/'
}

fn posix_is_absolute(path: &str) -> bool {
    path.as_bytes().first() == Some(&b'/')
}

fn posix_root(path: &str) -> &str {
    if posix_is_absolute(path) {
        "/"
    } else {
        ""
    }
}

fn posix_basename(path: &str) -> &str {
    let bytes = path.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b'/' {
        end -= 1;
    }
    if end == 0 {
        return "";
    }
    let mut start = end;
    while start > 0 && bytes[start - 1] != b'/' {
        start -= 1;
    }
    &path[start..end]
}

fn win32_is_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if is_win32_sep(bytes[0]) {
        return true;
    }
    bytes.len() > 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && is_win32_sep(bytes[2])
}

/// Pure port of Node.js `path.win32.parse(path).root`, preserving exact root
/// spelling for drive roots (`C:\`, `C:/`), drive-relative (`C:`), single
/// separator (`\`, `/`), and UNC roots (`\\server\share`, `\\server\share\`).
fn win32_root(path: &str) -> &str {
    let bytes = path.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return "";
    }
    if is_win32_sep(bytes[0]) {
        let mut root_end: usize = 1;
        if len > 1 && is_win32_sep(bytes[1]) {
            // Possible UNC path: \\server\share[\...]
            let mut j: usize = 2;
            let last = j;
            while j < len && !is_win32_sep(bytes[j]) {
                j += 1;
            }
            if j < len && j != last {
                let last_sep = j;
                while j < len && is_win32_sep(bytes[j]) {
                    j += 1;
                }
                if j < len && j != last_sep {
                    let last_share = j;
                    while j < len && !is_win32_sep(bytes[j]) {
                        j += 1;
                    }
                    if j == len {
                        return path;
                    }
                    if j != last_share {
                        root_end = j + 1;
                    }
                }
            }
        }
        return &path[..root_end];
    }
    if len > 1 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if len > 2 && is_win32_sep(bytes[2]) {
            return &path[..3];
        }
        return &path[..2];
    }
    ""
}

/// Pure port of Node.js `path.win32.basename(path)`.
fn win32_basename(path: &str) -> &str {
    let bytes = path.as_bytes();
    let start = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        2
    } else {
        0
    };
    let mut end = bytes.len();
    while end > start && is_win32_sep(bytes[end - 1]) {
        end -= 1;
    }
    if end <= start {
        return "";
    }
    let mut seg_start = end;
    while seg_start > start && !is_win32_sep(bytes[seg_start - 1]) {
        seg_start -= 1;
    }
    &path[seg_start..end]
}

/// Check whether `path` names one fixed Host location without process cwd or
/// current-drive resolution (`paths.ts:17-24`).
///
/// - For `platform != "win32"`: POSIX `isAbsolute` (starts with `'/'`).
/// - For `platform == "win32"`: Win32 `isAbsolute` AND `root` is neither `"\\"`
///   nor `"/"` (rejects drive-relative `C:work`, current-drive-rooted `\work`,
///   and incomplete UNC prefixes like `\\server`).
/// - Paths exceeding [`MAX_PATH_BYTES`] fail closed (`false`).
pub fn fully_qualified_workspace_path(path: &str, platform: &str) -> bool {
    if path.len() > MAX_PATH_BYTES {
        return false;
    }
    if platform != "win32" {
        return posix_is_absolute(path);
    }
    let root = win32_root(path);
    win32_is_absolute(path) && root != "\\" && root != "/"
}

/// Derive a default title from a canonical Workspace path (`paths.ts:33-40`):
/// returns the final segment (`basename`) when non-empty, otherwise the
/// complete `root` spelling for the injected `platform`.
///
/// Fails closed with [`WorkspaceErrorCode::InputTooLarge`] if `path` exceeds
/// [`MAX_PATH_BYTES`]. Never panics on empty or non-ASCII paths.
pub fn default_workspace_title(path: &str, platform: &str) -> Result<String, WorkspaceError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InputTooLarge,
            format!("path <= {MAX_PATH_BYTES} UTF-8 bytes"),
            format!("path_bytes={}", path.len()),
            "harness-workspace::default_workspace_title (paths.ts:33)",
        ));
    }
    let title = if platform == "win32" {
        let base = win32_basename(path);
        if base.is_empty() {
            win32_root(path)
        } else {
            base
        }
    } else {
        let base = posix_basename(path);
        if base.is_empty() {
            posix_root(path)
        } else {
            base
        }
    };
    Ok(title.to_string())
}

// ---------------------------------------------------------------------------
// Deletion-set BFS traversal (`deletion.ts:17-33`)
// ---------------------------------------------------------------------------

/// Coarse product classification of a Session (`core/session/src/types.ts:155`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionOrigin {
    /// `'subagent'`
    Subagent,
    /// `'side'`
    Side,
    /// `'rewind'`
    Rewind,
}

impl SessionOrigin {
    /// Stable wire string (`core/session/src/types.ts:155`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Subagent => "subagent",
            Self::Side => "side",
            Self::Rewind => "rewind",
        }
    }

    /// Parse one wire origin string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "subagent" => Some(Self::Subagent),
            "side" => Some(Self::Side),
            "rewind" => Some(Self::Rewind),
            _ => None,
        }
    }
}

/// Minimal lineage projection of `SessionHeader` needed by
/// [`collect_deletion_set`] (`deletion.ts:17-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLineageHeader {
    /// Session id.
    pub id: SessionId,
    /// Direct parent or source session id, if any.
    pub parent_session: Option<SessionId>,
    /// Product origin classification; `None` means ordinary session/fork.
    pub origin: Option<SessionOrigin>,
}

/// Collect the Sessions one permanent deletion removes (`deletion.ts:17-33`).
///
/// Starting at `root_id`, follows `parent_session` edges only into children
/// whose `origin` is `Some(SessionOrigin::Subagent)` or
/// `Some(SessionOrigin::Side)`; ordinary forks (`origin: None`) and `rewind`
/// children are excluded. Duplicate headers and lineage cycles are handled
/// safely, returning `root_id` first followed by descendants in breadth-first
/// order without duplicates.
///
/// Rejects `headers.len() > MAX_DELETION_HEADERS` with
/// [`WorkspaceErrorCode::CapacityExceeded`].
pub fn collect_deletion_set(
    root_id: &SessionId,
    headers: &[SessionLineageHeader],
) -> Result<Vec<SessionId>, WorkspaceError> {
    if headers.len() > MAX_DELETION_HEADERS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("headers <= {MAX_DELETION_HEADERS}"),
            format!("headers={}", headers.len()),
            "harness-workspace::collect_deletion_set (deletion.ts:17)",
        ));
    }

    let mut children: HashMap<&SessionId, Vec<&SessionId>> = HashMap::new();
    let mut edge_seen: HashSet<(&SessionId, &SessionId)> = HashSet::new();

    for header in headers {
        let Some(parent) = header.parent_session.as_ref() else {
            continue;
        };
        if !matches!(
            header.origin,
            Some(SessionOrigin::Subagent | SessionOrigin::Side)
        ) {
            continue;
        }
        if edge_seen.insert((parent, &header.id)) {
            children.entry(parent).or_default().push(&header.id);
        }
    }

    let mut collected: Vec<SessionId> = vec![root_id.clone()];
    let mut seen: HashSet<SessionId> = HashSet::new();
    seen.insert(root_id.clone());

    let mut index: usize = 0;
    while index < collected.len() {
        let current = collected[index].clone();
        if let Some(siblings) = children.get(&current) {
            for &child in siblings {
                if seen.insert(child.clone()) {
                    collected.push(child.clone());
                }
            }
        }
        index = index.checked_add(1).ok_or_else(|| {
            WorkspaceError::new(
                WorkspaceErrorCode::CapacityExceeded,
                "BFS cursor within usize",
                "cursor overflow",
                "harness-workspace::collect_deletion_set (deletion.ts:28)",
            )
        })?;
    }

    Ok(collected)
}

// ---------------------------------------------------------------------------
// Durable spec records & domain state (`spec.ts:27-142`)
// ---------------------------------------------------------------------------

/// Stored form of one environment (`spec.ts:34-41`).
///
/// `resources` must contain at least one directory resource (`kind: 'dir'`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentRecord {
    /// Ordered directory resources (`1..=MAX_ENVIRONMENT_RESOURCES`).
    pub resources: Vec<EnvironmentResource>,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// ISO-8601 last-update timestamp.
    pub updated_at: String,
}

/// Stored form of one v3 workspace record (`spec.ts:48-57`).
///
/// `Debug` redacts `title` (byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct WorkspaceRecord {
    /// Display title.
    pub title: String,
    /// Owned default environment id.
    pub default_environment_id: EnvironmentId,
    /// Ordered accounted session ids.
    pub session_ids: Vec<SessionId>,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// ISO-8601 last-update timestamp.
    pub updated_at: String,
}

impl fmt::Debug for WorkspaceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkspaceRecord")
            .field("title_len", &self.title.len())
            .field("default_environment_id", &self.default_environment_id)
            .field("session_ids_len", &self.session_ids.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Legacy domain version 2 workspace record (`spec.ts:64-73`).
///
/// `Debug` redacts `path` and `title` (byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryWorkspaceRecord {
    /// Canonical directory path stamped at create.
    pub path: String,
    /// Display title.
    pub title: String,
    /// Ordered accounted session ids.
    pub session_ids: Vec<SessionId>,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// ISO-8601 last-update timestamp.
    pub updated_at: String,
}

impl fmt::Debug for DirectoryWorkspaceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryWorkspaceRecord")
            .field("path_len", &self.path.len())
            .field("title_len", &self.title.len())
            .field("session_ids_len", &self.session_ids.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Stored union of the `workspaces` table (`spec.ts:79-84`).
///
/// Current v3 form is always tried first; v2 is tried only if v3 fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredWorkspaceRecord {
    /// Current v3 record with `defaultEnvironmentId`.
    Current(WorkspaceRecord),
    /// Legacy v2 record with `path`.
    DirectoryV2(DirectoryWorkspaceRecord),
}

/// Recoverable two-write mutation marker (`spec.ts:91-94`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspacePendingMutation {
    /// `{ operation: 'create', workspaceId }`
    Create {
        /// Workspace being created.
        workspace_id: WorkspaceId,
    },
    /// `{ operation: 'delete', workspaceId }`
    Delete {
        /// Workspace being deleted.
        workspace_id: WorkspaceId,
    },
}

impl WorkspacePendingMutation {
    /// Stable wire operation discriminant (`"create"` or `"delete"`).
    pub const fn operation(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create",
            Self::Delete { .. } => "delete",
        }
    }

    /// Borrow the target workspace id.
    pub fn workspace_id(&self) -> &WorkspaceId {
        match self {
            Self::Create { workspace_id } | Self::Delete { workspace_id } => workspace_id,
        }
    }
}

/// Durable workspace registry global state (`spec.ts:108-119`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDomainState {
    /// Distinguishes a valid empty registry from one needing bootstrap.
    pub initialized: bool,
    /// First-use workspace identity, retained after deletion.
    pub default_workspace_id: Option<WorkspaceId>,
    /// Authoritative display order of registered workspaces.
    pub workspace_ids: Vec<WorkspaceId>,
    /// Registry-global archived session set (defaults to `[]` when absent on medium).
    pub archived_session_ids: Vec<SessionId>,
    /// Registry-global pinned session set (defaults to `[]` when absent on medium).
    pub pinned_session_ids: Vec<SessionId>,
    /// Optional interrupted two-write marker.
    pub pending_mutation: Option<WorkspacePendingMutation>,
}

impl WorkspaceDomainState {
    /// Initial durable global state (`spec.ts:136`).
    pub fn initial() -> Self {
        Self {
            initialized: false,
            default_workspace_id: None,
            workspace_ids: Vec::new(),
            archived_session_ids: Vec::new(),
            pinned_session_ids: Vec::new(),
            pending_mutation: None,
        }
    }
}

/// Static workspace domain specification descriptor (`spec.ts:130-142`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceDomainSpec {
    /// Domain name (`"workspace"`).
    pub name: &'static str,
    /// Current schema version (`3`).
    pub version: u32,
    /// Backward-compatible versions opened for startup rewrite (`&[2]`).
    pub compatible_versions: &'static [u32],
    /// Initial empty global state (`initialized: false`, empty lists).
    pub initial_state: WorkspaceDomainState,
    /// Table names (`["workspaces", "environments"]`).
    pub tables: [&'static str; 2],
}

/// Construct the canonical workspace domain spec descriptor (`spec.ts:130-142`).
pub fn workspace_domain_spec() -> WorkspaceDomainSpec {
    WorkspaceDomainSpec {
        name: WORKSPACE_DOMAIN_NAME,
        version: WORKSPACE_DOMAIN_VERSION,
        compatible_versions: &WORKSPACE_DOMAIN_COMPATIBLE_VERSIONS,
        initial_state: WorkspaceDomainState::initial(),
        tables: [WORKSPACE_TABLE_WORKSPACES, WORKSPACE_TABLE_ENVIRONMENTS],
    }
}

// ---------------------------------------------------------------------------
// Record validators & bounded JSON parsers (`spec.ts:27-116`)
// ---------------------------------------------------------------------------

fn check_bounded_str(
    value: &str,
    max_bytes: usize,
    field: &'static str,
    location: &'static str,
) -> Result<(), WorkspaceError> {
    if value.len() > max_bytes {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InputTooLarge,
            format!("{field} <= {max_bytes} UTF-8 bytes"),
            format!("{field}_bytes={}", value.len()),
            location,
        ));
    }
    Ok(())
}

/// Validate an [`EnvironmentRecord`] (`spec.ts:27-38`).
pub fn validate_environment_record(record: &EnvironmentRecord) -> Result<(), WorkspaceError> {
    let loc = "harness-workspace::validate_environment_record (spec.ts:34-38)";
    if record.resources.is_empty() {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "resources.len() >= 1",
            "resources_len=0",
            loc,
        ));
    }
    if record.resources.len() > MAX_ENVIRONMENT_RESOURCES {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("resources.len() <= {MAX_ENVIRONMENT_RESOURCES}"),
            format!("resources_len={}", record.resources.len()),
            loc,
        ));
    }
    for res in &record.resources {
        check_bounded_str(res.path(), MAX_PATH_BYTES, "resource.path", loc)?;
    }
    check_bounded_str(&record.created_at, MAX_TIMESTAMP_BYTES, "createdAt", loc)?;
    check_bounded_str(&record.updated_at, MAX_TIMESTAMP_BYTES, "updatedAt", loc)?;
    Ok(())
}

/// Validate a [`WorkspaceRecord`] (`spec.ts:48-54`).
pub fn validate_workspace_record(record: &WorkspaceRecord) -> Result<(), WorkspaceError> {
    let loc = "harness-workspace::validate_workspace_record (spec.ts:48-54)";
    check_bounded_str(&record.title, MAX_TITLE_BYTES, "title", loc)?;
    if record.session_ids.len() > MAX_SESSION_IDS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("sessionIds.len() <= {MAX_SESSION_IDS}"),
            format!("sessionIds_len={}", record.session_ids.len()),
            loc,
        ));
    }
    for sid in &record.session_ids {
        check_bounded_str(sid.as_str(), MAX_ID_BYTES, "sessionId", loc)?;
    }
    check_bounded_str(&record.created_at, MAX_TIMESTAMP_BYTES, "createdAt", loc)?;
    check_bounded_str(&record.updated_at, MAX_TIMESTAMP_BYTES, "updatedAt", loc)?;
    Ok(())
}

/// Validate a v2 [`DirectoryWorkspaceRecord`] (`spec.ts:64-70`).
pub fn validate_directory_workspace_record(
    record: &DirectoryWorkspaceRecord,
) -> Result<(), WorkspaceError> {
    let loc = "harness-workspace::validate_directory_workspace_record (spec.ts:64-70)";
    check_bounded_str(&record.path, MAX_PATH_BYTES, "path", loc)?;
    check_bounded_str(&record.title, MAX_TITLE_BYTES, "title", loc)?;
    if record.session_ids.len() > MAX_SESSION_IDS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("sessionIds.len() <= {MAX_SESSION_IDS}"),
            format!("sessionIds_len={}", record.session_ids.len()),
            loc,
        ));
    }
    for sid in &record.session_ids {
        check_bounded_str(sid.as_str(), MAX_ID_BYTES, "sessionId", loc)?;
    }
    check_bounded_str(&record.created_at, MAX_TIMESTAMP_BYTES, "createdAt", loc)?;
    check_bounded_str(&record.updated_at, MAX_TIMESTAMP_BYTES, "updatedAt", loc)?;
    Ok(())
}

/// Validate a [`WorkspaceDomainState`] (`spec.ts:108-116`).
pub fn validate_workspace_domain_state(state: &WorkspaceDomainState) -> Result<(), WorkspaceError> {
    let loc = "harness-workspace::validate_workspace_domain_state (spec.ts:108-116)";
    if state.workspace_ids.len() > MAX_WORKSPACES {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("workspaceIds.len() <= {MAX_WORKSPACES}"),
            format!("workspaceIds_len={}", state.workspace_ids.len()),
            loc,
        ));
    }
    if state.archived_session_ids.len() > MAX_SESSION_IDS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("archivedSessionIds.len() <= {MAX_SESSION_IDS}"),
            format!("archivedSessionIds_len={}", state.archived_session_ids.len()),
            loc,
        ));
    }
    if state.pinned_session_ids.len() > MAX_SESSION_IDS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("pinnedSessionIds.len() <= {MAX_SESSION_IDS}"),
            format!("pinnedSessionIds_len={}", state.pinned_session_ids.len()),
            loc,
        ));
    }
    for sid in state
        .archived_session_ids
        .iter()
        .chain(state.pinned_session_ids.iter())
    {
        check_bounded_str(sid.as_str(), MAX_ID_BYTES, "sessionId", loc)?;
    }
    Ok(())
}

fn parse_bounded_json(raw: &str, location: &'static str) -> Result<JsonValue, WorkspaceError> {
    let limits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_RECORD_JSON_BYTES);
    parse_json_with_limits(raw, limits).map_err(|err| {
        WorkspaceError::new(
            WorkspaceErrorCode::InvalidJson,
            err.expected,
            err.found,
            location,
        )
    })
}

fn req_str<'a>(
    obj: &'a std::collections::BTreeMap<String, JsonValue>,
    key: &'static str,
    max_bytes: usize,
    location: &'static str,
) -> Result<&'a str, WorkspaceError> {
    let Some(val) = obj.get(key) else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            format!("required string field '{key}'"),
            "missing",
            location,
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            format!("string field '{key}'"),
            val.kind_name(),
            location,
        ));
    };
    check_bounded_str(s, max_bytes, key, location)?;
    Ok(s)
}

fn parse_session_id_array(
    val: &JsonValue,
    field: &'static str,
    location: &'static str,
) -> Result<Vec<SessionId>, WorkspaceError> {
    let Some(items) = val.as_array() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            format!("array of session ids for '{field}'"),
            val.kind_name(),
            location,
        ));
    };
    if items.len() > MAX_SESSION_IDS {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("{field}.len() <= {MAX_SESSION_IDS}"),
            format!("{field}_len={}", items.len()),
            location,
        ));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(raw) = item.as_str() else {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidRecord,
                format!("string element in '{field}'"),
                item.kind_name(),
                location,
            ));
        };
        check_bounded_str(raw, MAX_ID_BYTES, "sessionId", location)?;
        let sid = SessionId::new(raw).map_err(|_| {
            WorkspaceError::new(
                WorkspaceErrorCode::InvalidId,
                "non-empty SessionId",
                "len=0",
                location,
            )
        })?;
        out.push(sid);
    }
    Ok(out)
}

/// Decode and validate one [`EnvironmentRecord`] from a [`JsonValue`]
/// (`spec.ts:27-38`).
pub fn parse_environment_record_value(value: &JsonValue) -> Result<EnvironmentRecord, WorkspaceError> {
    let loc = "harness-workspace::parse_environment_record_value (spec.ts:27-38)";
    let Some(obj) = value.as_object() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "JSON object for environmentRecord",
            value.kind_name(),
            loc,
        ));
    };
    let Some(res_val) = obj.get("resources") else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "required array 'resources'",
            "missing",
            loc,
        ));
    };
    let Some(items) = res_val.as_array() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "array for 'resources'",
            res_val.kind_name(),
            loc,
        ));
    };
    if items.is_empty() {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "resources.len() >= 1",
            "resources_len=0",
            loc,
        ));
    }
    if items.len() > MAX_ENVIRONMENT_RESOURCES {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("resources.len() <= {MAX_ENVIRONMENT_RESOURCES}"),
            format!("resources_len={}", items.len()),
            loc,
        ));
    }
    let mut resources = Vec::with_capacity(items.len());
    for item in items {
        let Some(res_obj) = item.as_object() else {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidRecord,
                "object for environmentResource",
                item.kind_name(),
                loc,
            ));
        };
        let kind = req_str(res_obj, "kind", 32, loc)?;
        if kind != DirectoryResource::KIND {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidRecord,
                "environmentResource.kind == 'dir'",
                format!("kind_len={}", kind.len()),
                loc,
            ));
        }
        let path = req_str(res_obj, "path", MAX_PATH_BYTES, loc)?;
        resources.push(EnvironmentResource::dir(path));
    }
    let created_at = req_str(obj, "createdAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let updated_at = req_str(obj, "updatedAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let record = EnvironmentRecord {
        resources,
        created_at,
        updated_at,
    };
    validate_environment_record(&record)?;
    Ok(record)
}

/// Parse bounded JSON into an [`EnvironmentRecord`] (`spec.ts:27-38`).
pub fn parse_environment_record_json(raw: &str) -> Result<EnvironmentRecord, WorkspaceError> {
    let val = parse_bounded_json(
        raw,
        "harness-workspace::parse_environment_record_json (spec.ts:34-38)",
    )?;
    parse_environment_record_value(&val)
}

/// Decode and validate one current v3 [`WorkspaceRecord`] from a [`JsonValue`]
/// (`spec.ts:48-54`).
pub fn parse_workspace_record_value(value: &JsonValue) -> Result<WorkspaceRecord, WorkspaceError> {
    let loc = "harness-workspace::parse_workspace_record_value (spec.ts:48-54)";
    let Some(obj) = value.as_object() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "JSON object for workspaceRecord",
            value.kind_name(),
            loc,
        ));
    };
    let title = req_str(obj, "title", MAX_TITLE_BYTES, loc)?.to_string();
    let env_id_raw = req_str(obj, "defaultEnvironmentId", MAX_ID_BYTES, loc)?;
    let default_environment_id = EnvironmentId::new(env_id_raw)?;
    let Some(sids_val) = obj.get("sessionIds") else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "required array 'sessionIds'",
            "missing",
            loc,
        ));
    };
    let session_ids = parse_session_id_array(sids_val, "sessionIds", loc)?;
    let created_at = req_str(obj, "createdAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let updated_at = req_str(obj, "updatedAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let record = WorkspaceRecord {
        title,
        default_environment_id,
        session_ids,
        created_at,
        updated_at,
    };
    validate_workspace_record(&record)?;
    Ok(record)
}

/// Parse bounded JSON into a current v3 [`WorkspaceRecord`] (`spec.ts:48-54`).
pub fn parse_workspace_record_json(raw: &str) -> Result<WorkspaceRecord, WorkspaceError> {
    let val = parse_bounded_json(
        raw,
        "harness-workspace::parse_workspace_record_json (spec.ts:48-54)",
    )?;
    parse_workspace_record_value(&val)
}

/// Decode and validate one legacy v2 [`DirectoryWorkspaceRecord`] from a
/// [`JsonValue`] (`spec.ts:64-70`).
pub fn parse_directory_workspace_record_value(
    value: &JsonValue,
) -> Result<DirectoryWorkspaceRecord, WorkspaceError> {
    let loc = "harness-workspace::parse_directory_workspace_record_value (spec.ts:64-70)";
    let Some(obj) = value.as_object() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "JSON object for directoryWorkspaceRecord",
            value.kind_name(),
            loc,
        ));
    };
    let path = req_str(obj, "path", MAX_PATH_BYTES, loc)?.to_string();
    let title = req_str(obj, "title", MAX_TITLE_BYTES, loc)?.to_string();
    let Some(sids_val) = obj.get("sessionIds") else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "required array 'sessionIds'",
            "missing",
            loc,
        ));
    };
    let session_ids = parse_session_id_array(sids_val, "sessionIds", loc)?;
    let created_at = req_str(obj, "createdAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let updated_at = req_str(obj, "updatedAt", MAX_TIMESTAMP_BYTES, loc)?.to_string();
    let record = DirectoryWorkspaceRecord {
        path,
        title,
        session_ids,
        created_at,
        updated_at,
    };
    validate_directory_workspace_record(&record)?;
    Ok(record)
}

/// Parse bounded JSON into a legacy v2 [`DirectoryWorkspaceRecord`] (`spec.ts:64-70`).
pub fn parse_directory_workspace_record_json(
    raw: &str,
) -> Result<DirectoryWorkspaceRecord, WorkspaceError> {
    let val = parse_bounded_json(
        raw,
        "harness-workspace::parse_directory_workspace_record_json (spec.ts:64-70)",
    )?;
    parse_directory_workspace_record_value(&val)
}

/// Decode a [`StoredWorkspaceRecord`] union from a [`JsonValue`] (`spec.ts:79-84`):
/// tries current v3 [`WorkspaceRecord`] first, then falls back to legacy v2
/// [`DirectoryWorkspaceRecord`].
pub fn parse_stored_workspace_record_value(
    value: &JsonValue,
) -> Result<StoredWorkspaceRecord, WorkspaceError> {
    if let Ok(current) = parse_workspace_record_value(value) {
        return Ok(StoredWorkspaceRecord::Current(current));
    }
    if let Ok(v2) = parse_directory_workspace_record_value(value) {
        return Ok(StoredWorkspaceRecord::DirectoryV2(v2));
    }
    Err(WorkspaceError::new(
        WorkspaceErrorCode::InvalidRecord,
        "workspaceRecord (v3) or directoryWorkspaceRecord (v2)",
        value.kind_name(),
        "harness-workspace::parse_stored_workspace_record_value (spec.ts:79)",
    ))
}

/// Parse bounded JSON into a [`StoredWorkspaceRecord`] union (`spec.ts:79-84`).
pub fn parse_stored_workspace_record_json(
    raw: &str,
) -> Result<StoredWorkspaceRecord, WorkspaceError> {
    let val = parse_bounded_json(
        raw,
        "harness-workspace::parse_stored_workspace_record_json (spec.ts:79)",
    )?;
    parse_stored_workspace_record_value(&val)
}

fn parse_pending_mutation_value(
    value: &JsonValue,
) -> Result<WorkspacePendingMutation, WorkspaceError> {
    let loc = "harness-workspace::parse_pending_mutation_value (spec.ts:91-94)";
    let Some(obj) = value.as_object() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "JSON object for workspacePendingMutation",
            value.kind_name(),
            loc,
        ));
    };
    let op = req_str(obj, "operation", 32, loc)?;
    let ws_id_raw = req_str(obj, "workspaceId", MAX_ID_BYTES, loc)?;
    let workspace_id = WorkspaceId::new(ws_id_raw)?;
    match op {
        "create" => Ok(WorkspacePendingMutation::Create { workspace_id }),
        "delete" => Ok(WorkspacePendingMutation::Delete { workspace_id }),
        _ => Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "operation 'create' | 'delete'",
            format!("op_len={}", op.len()),
            loc,
        )),
    }
}

/// Decode and validate durable [`WorkspaceDomainState`] from a [`JsonValue`]
/// (`spec.ts:108-116`): `archivedSessionIds` and `pinnedSessionIds` default to
/// `[]` when omitted.
pub fn parse_workspace_domain_state_value(
    value: &JsonValue,
) -> Result<WorkspaceDomainState, WorkspaceError> {
    let loc = "harness-workspace::parse_workspace_domain_state_value (spec.ts:108-116)";
    let Some(obj) = value.as_object() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "JSON object for workspaceDomainState",
            value.kind_name(),
            loc,
        ));
    };
    let Some(init_val) = obj.get("initialized") else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "required boolean 'initialized'",
            "missing",
            loc,
        ));
    };
    let Some(initialized) = init_val.as_bool() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "boolean 'initialized'",
            init_val.kind_name(),
            loc,
        ));
    };

    let default_workspace_id = match obj.get("defaultWorkspaceId") {
        None => None,
        Some(v) => {
            let Some(raw) = v.as_str() else {
                return Err(WorkspaceError::new(
                    WorkspaceErrorCode::InvalidRecord,
                    "string 'defaultWorkspaceId'",
                    v.kind_name(),
                    loc,
                ));
            };
            Some(WorkspaceId::new(raw)?)
        }
    };

    let Some(ws_ids_val) = obj.get("workspaceIds") else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "required array 'workspaceIds'",
            "missing",
            loc,
        ));
    };
    let Some(ws_items) = ws_ids_val.as_array() else {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::InvalidRecord,
            "array 'workspaceIds'",
            ws_ids_val.kind_name(),
            loc,
        ));
    };
    if ws_items.len() > MAX_WORKSPACES {
        return Err(WorkspaceError::new(
            WorkspaceErrorCode::CapacityExceeded,
            format!("workspaceIds.len() <= {MAX_WORKSPACES}"),
            format!("workspaceIds_len={}", ws_items.len()),
            loc,
        ));
    }
    let mut workspace_ids = Vec::with_capacity(ws_items.len());
    for item in ws_items {
        let Some(raw) = item.as_str() else {
            return Err(WorkspaceError::new(
                WorkspaceErrorCode::InvalidRecord,
                "string element in 'workspaceIds'",
                item.kind_name(),
                loc,
            ));
        };
        workspace_ids.push(WorkspaceId::new(raw)?);
    }

    let archived_session_ids = match obj.get("archivedSessionIds") {
        None => Vec::new(),
        Some(v) => parse_session_id_array(v, "archivedSessionIds", loc)?,
    };

    let pinned_session_ids = match obj.get("pinnedSessionIds") {
        None => Vec::new(),
        Some(v) => parse_session_id_array(v, "pinnedSessionIds", loc)?,
    };

    let pending_mutation = match obj.get("pendingMutation") {
        None => None,
        Some(v) => Some(parse_pending_mutation_value(v)?),
    };

    let state = WorkspaceDomainState {
        initialized,
        default_workspace_id,
        workspace_ids,
        archived_session_ids,
        pinned_session_ids,
        pending_mutation,
    };
    validate_workspace_domain_state(&state)?;
    Ok(state)
}

/// Parse bounded JSON into [`WorkspaceDomainState`] (`spec.ts:108-116`).
pub fn parse_workspace_domain_state_json(raw: &str) -> Result<WorkspaceDomainState, WorkspaceError> {
    let val = parse_bounded_json(
        raw,
        "harness-workspace::parse_workspace_domain_state_json (spec.ts:108-116)",
    )?;
    parse_workspace_domain_state_value(&val)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(s: &str) -> SessionId {
        SessionId::new(s).unwrap()
    }

    fn hdr(id: &str, parent: Option<&str>, origin: Option<SessionOrigin>) -> SessionLineageHeader {
        SessionLineageHeader {
            id: sid(id),
            parent_session: parent.map(sid),
            origin,
        }
    }

    #[test]
    fn caps_domain_spec_constants_and_error_codes() {
        assert_eq!(declared_caps().len(), 0);
        let spec = workspace_domain_spec();
        assert_eq!(spec.name, "workspace");
        assert_eq!(spec.version, 3);
        assert_eq!(spec.compatible_versions, &[2]);
        assert!(!spec.initial_state.initialized);
        assert_eq!(spec.initial_state.default_workspace_id, None);
        assert!(spec.initial_state.workspace_ids.is_empty());
        assert!(spec.initial_state.archived_session_ids.is_empty());
        assert!(spec.initial_state.pinned_session_ids.is_empty());
        assert_eq!(spec.initial_state.pending_mutation, None);
        assert_eq!(spec.tables, ["workspaces", "environments"]);

        for code in [
            WorkspaceErrorCode::InvalidId,
            WorkspaceErrorCode::InputTooLarge,
            WorkspaceErrorCode::CapacityExceeded,
            WorkspaceErrorCode::InvalidJson,
            WorkspaceErrorCode::InvalidRecord,
        ] {
            assert_eq!(WorkspaceErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(WorkspaceErrorCode::parse("UNKNOWN"), None);

        for origin in [
            SessionOrigin::Subagent,
            SessionOrigin::Side,
            SessionOrigin::Rewind,
        ] {
            assert_eq!(SessionOrigin::parse(origin.as_str()), Some(origin));
        }
        assert_eq!(SessionOrigin::parse("fork"), None);
    }

    #[test]
    fn fully_qualified_path_and_default_title_posix_and_win32() {
        // Upstream workspace.spec.ts:402-418 + win32/posix edge cases.
        assert!(fully_qualified_workspace_path(r"C:\", "win32"));
        assert!(fully_qualified_workspace_path(r"C:\work", "win32"));
        assert!(fully_qualified_workspace_path("C:/work/", "win32"));
        assert!(fully_qualified_workspace_path(r"\\server\share", "win32"));
        assert!(fully_qualified_workspace_path(
            r"\\server\share\dir",
            "win32"
        ));
        assert!(fully_qualified_workspace_path("//server/share", "win32"));
        assert!(fully_qualified_workspace_path(r"\\?\C:\work", "win32"));

        assert!(!fully_qualified_workspace_path("C:", "win32"));
        assert!(!fully_qualified_workspace_path("C:work", "win32"));
        assert!(!fully_qualified_workspace_path(r"\work", "win32"));
        assert!(!fully_qualified_workspace_path("/work", "win32"));
        assert!(!fully_qualified_workspace_path(r"\", "win32"));
        assert!(!fully_qualified_workspace_path("/", "win32"));
        assert!(!fully_qualified_workspace_path(r"\\", "win32"));
        assert!(!fully_qualified_workspace_path(r"\\server", "win32"));
        assert!(!fully_qualified_workspace_path(r"\\server\", "win32"));
        assert!(!fully_qualified_workspace_path(".", "win32"));
        assert!(!fully_qualified_workspace_path("", "win32"));

        assert!(fully_qualified_workspace_path("/", "linux"));
        assert!(fully_qualified_workspace_path("/work", "darwin"));
        assert!(!fully_qualified_workspace_path("work", "linux"));
        assert!(!fully_qualified_workspace_path("", "linux"));

        // defaultWorkspaceTitle matches Node.js path.basename || path.parse.root.
        assert_eq!(default_workspace_title(r"C:\", "win32").unwrap(), r"C:\");
        assert_eq!(default_workspace_title("C:/", "win32").unwrap(), "C:/");
        assert_eq!(default_workspace_title(r"C:\work", "win32").unwrap(), "work");
        assert_eq!(
            default_workspace_title(r"C:\work\", "win32").unwrap(),
            "work"
        );
        assert_eq!(
            default_workspace_title(r"\\server\share", "win32").unwrap(),
            "share"
        );
        assert_eq!(
            default_workspace_title(r"\\server\share\", "win32").unwrap(),
            "share"
        );
        assert_eq!(
            default_workspace_title(r"\\server\share\dir", "win32").unwrap(),
            "dir"
        );
        assert_eq!(default_workspace_title("/", "linux").unwrap(), "/");
        assert_eq!(default_workspace_title("///", "linux").unwrap(), "/");
        assert_eq!(default_workspace_title("/work", "darwin").unwrap(), "work");
        assert_eq!(default_workspace_title("/work/", "darwin").unwrap(), "work");
        assert_eq!(default_workspace_title("", "linux").unwrap(), "");
        assert_eq!(
            default_workspace_title("/项目/工作区/", "linux").unwrap(),
            "工作区"
        );
        assert_eq!(
            default_workspace_title(r"C:\项目\工作区\", "win32").unwrap(),
            "工作区"
        );

        // Oversized path fails closed.
        let huge = format!("/{}", "a".repeat(MAX_PATH_BYTES));
        assert!(!fully_qualified_workspace_path(&huge, "linux"));
        assert_eq!(
            default_workspace_title(&huge, "linux").unwrap_err().code,
            WorkspaceErrorCode::InputTooLarge
        );
    }

    #[test]
    fn collect_deletion_set_bfs_filters_origins_dedupes_and_handles_cycles() {
        // Mirrors upstream deletion.spec.ts:202-216.
        let headers = vec![
            hdr("root", None, None),
            hdr("nested", Some("agent"), Some(SessionOrigin::Subagent)),
            hdr("agent", Some("root"), Some(SessionOrigin::Subagent)),
            hdr("agent", Some("root"), Some(SessionOrigin::Subagent)),
            hdr("side", Some("root"), Some(SessionOrigin::Side)),
            hdr("historical-fork", Some("root"), None),
            hdr("rewind", Some("root"), Some(SessionOrigin::Rewind)),
            hdr("cycle", Some("nested"), Some(SessionOrigin::Side)),
            hdr("root", Some("cycle"), Some(SessionOrigin::Side)),
        ];
        let result = collect_deletion_set(&sid("root"), &headers).unwrap();
        let names: Vec<&str> = result.iter().map(SessionId::as_str).collect();
        assert_eq!(names, vec!["root", "agent", "side", "nested", "cycle"]);

        let lonely = collect_deletion_set(&sid("lonely"), &headers).unwrap();
        assert_eq!(lonely, vec![sid("lonely")]);

        // Empty headers returns only root.
        let empty = collect_deletion_set(&sid("solo"), &[]).unwrap();
        assert_eq!(empty, vec![sid("solo")]);
    }

    #[test]
    fn spec_records_and_stored_union_validation() {
        // environmentRecord: >=1 resource and every kind == "dir".
        let env_ok = parse_environment_record_json(
            r#"{"resources":[{"kind":"dir","path":"/repo"},{"kind":"dir","path":"/extra"}],"createdAt":"2026-07-24T00:00:00.000Z","updatedAt":"2026-07-24T00:00:00.000Z"}"#,
        )
        .unwrap();
        assert_eq!(env_ok.resources.len(), 2);
        assert_eq!(env_ok.resources[0].kind(), "dir");
        assert_eq!(env_ok.resources[0].path(), "/repo");

        let env_snap = Environment {
            id: EnvironmentId::new("env-1").unwrap(),
            resources: env_ok.resources.clone(),
            created_at: env_ok.created_at.clone(),
            updated_at: env_ok.updated_at.clone(),
        };
        assert_eq!(env_snap.main_directory(), Some("/repo"));

        for bad_env in [
            r#"{"resources":[],"createdAt":"t","updatedAt":"t"}"#,
            r#"{"resources":[{"kind":"ssh","path":"/repo"}],"createdAt":"t","updatedAt":"t"}"#,
            r#"{"resources":[{"path":"/repo"}],"createdAt":"t","updatedAt":"t"}"#,
            r#"{"resources":[{"kind":"dir","path":"/repo"}],"createdAt":"t"}"#,
            "not json",
        ] {
            assert!(parse_environment_record_json(bad_env).is_err());
        }

        // StoredWorkspaceRecord union: tries v3 (current) first, then v2 (directory).
        let v3_json = r#"{"title":"proj","defaultEnvironmentId":"env-1","sessionIds":["s1","s2"],"createdAt":"t1","updatedAt":"t2"}"#;
        let v2_json = r#"{"path":"/repo/proj","title":"proj","sessionIds":["s1"],"createdAt":"t1","updatedAt":"t2"}"#;
        let both_json = r#"{"path":"/repo/proj","title":"proj","defaultEnvironmentId":"env-1","sessionIds":[],"createdAt":"t1","updatedAt":"t2"}"#;

        match parse_stored_workspace_record_json(v3_json).unwrap() {
            StoredWorkspaceRecord::Current(rec) => {
                assert_eq!(rec.default_environment_id.as_str(), "env-1");
                assert_eq!(rec.session_ids, vec![sid("s1"), sid("s2")]);
            }
            StoredWorkspaceRecord::DirectoryV2(_) => panic!("expected Current"),
        }

        match parse_stored_workspace_record_json(v2_json).unwrap() {
            StoredWorkspaceRecord::DirectoryV2(rec) => {
                assert_eq!(rec.path, "/repo/proj");
                assert_eq!(rec.session_ids, vec![sid("s1")]);
            }
            StoredWorkspaceRecord::Current(_) => panic!("expected DirectoryV2"),
        }

        // When both fields are present, current (v3) wins just like z.union([workspaceRecord, directoryWorkspaceRecord]).
        assert!(matches!(
            parse_stored_workspace_record_json(both_json).unwrap(),
            StoredWorkspaceRecord::Current(_)
        ));

        // Missing fields fail closed.
        assert_eq!(
            parse_stored_workspace_record_json(r#"{"title":"proj","sessionIds":[]}"#)
                .unwrap_err()
                .code,
            WorkspaceErrorCode::InvalidRecord
        );
    }

    #[test]
    fn workspace_domain_state_defaults_and_pending_mutation() {
        // Legacy state omitting archivedSessionIds & pinnedSessionIds defaults both to [].
        let minimal = parse_workspace_domain_state_json(
            r#"{"initialized":true,"workspaceIds":["w1","w2"]}"#,
        )
        .unwrap();
        assert!(minimal.initialized);
        assert_eq!(minimal.default_workspace_id, None);
        assert_eq!(minimal.workspace_ids.len(), 2);
        assert!(minimal.archived_session_ids.is_empty());
        assert!(minimal.pinned_session_ids.is_empty());
        assert_eq!(minimal.pending_mutation, None);

        // Full state with create & delete pendingMutation.
        let with_create = parse_workspace_domain_state_json(
            r#"{"initialized":true,"defaultWorkspaceId":"w1","workspaceIds":["w1"],"archivedSessionIds":["s-arch"],"pinnedSessionIds":["s-pin"],"pendingMutation":{"operation":"create","workspaceId":"w2"}}"#,
        )
        .unwrap();
        assert_eq!(
            with_create.default_workspace_id.as_ref().map(WorkspaceId::as_str),
            Some("w1")
        );
        assert_eq!(with_create.archived_session_ids, vec![sid("s-arch")]);
        assert_eq!(with_create.pinned_session_ids, vec![sid("s-pin")]);
        let pm = with_create.pending_mutation.as_ref().unwrap();
        assert_eq!(pm.operation(), "create");
        assert_eq!(pm.workspace_id().as_str(), "w2");

        let with_delete = parse_workspace_domain_state_json(
            r#"{"initialized":false,"workspaceIds":[],"pendingMutation":{"operation":"delete","workspaceId":"w9"}}"#,
        )
        .unwrap();
        assert_eq!(
            with_delete.pending_mutation,
            Some(WorkspacePendingMutation::Delete {
                workspace_id: WorkspaceId::new("w9").unwrap(),
            })
        );

        // Invalid operation or null optional fields fail closed.
        for bad in [
            r#"{"initialized":true,"workspaceIds":[],"pendingMutation":{"operation":"rename","workspaceId":"w1"}}"#,
            r#"{"initialized":true,"workspaceIds":[],"archivedSessionIds":null}"#,
            r#"{"initialized":true,"workspaceIds":[],"pinnedSessionIds":null}"#,
            r#"{"initialized":true,"workspaceIds":[],"defaultWorkspaceId":null}"#,
            r#"{"initialized":true,"workspaceIds":[""]}"#,
            r#"{"workspaceIds":[]}"#,
        ] {
            assert!(parse_workspace_domain_state_json(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn bar_v2_bounds_debug_redaction_and_error_conversion() {
        // Empty and oversized IDs rejected.
        let err_empty = WorkspaceId::new("").unwrap_err();
        assert_eq!(err_empty.code, WorkspaceErrorCode::InvalidId);
        assert_eq!(err_empty.into_harness_error().code, ErrorCode::InvalidId);
        assert_eq!(
            EnvironmentId::new("e".repeat(MAX_ID_BYTES + 1))
                .unwrap_err()
                .code,
            WorkspaceErrorCode::InvalidId
        );

        // Oversized JSON fails closed without deep traversal.
        let huge_json = format!(r#"{{"initialized":true,"workspaceIds":[]}}{}"#, " ".repeat(MAX_RECORD_JSON_BYTES));
        assert_eq!(
            parse_workspace_domain_state_json(&huge_json)
                .unwrap_err()
                .code,
            WorkspaceErrorCode::InvalidJson
        );

        // Deeply nested JSON fails closed.
        let deep = format!("{}{}", "[".repeat(MAX_JSON_DEPTH + 4), "]".repeat(MAX_JSON_DEPTH + 4));
        assert_eq!(
            parse_environment_record_json(&deep).unwrap_err().code,
            WorkspaceErrorCode::InvalidJson
        );

        // Debug redacts raw paths and workspace titles.
        let dir_res = DirectoryResource {
            path: "/secret/private/workspace/path".to_string(),
        };
        let dbg_dir = format!("{dir_res:?}");
        assert!(!dbg_dir.contains("secret"));
        assert!(!dbg_dir.contains("private"));
        assert!(dbg_dir.contains("path_len"));

        let v2 = DirectoryWorkspaceRecord {
            path: "/secret/v2/path".to_string(),
            title: "SECRET_TITLE_V2".to_string(),
            session_ids: vec![sid("s1")],
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        };
        let dbg_v2 = format!("{v2:?}");
        assert!(!dbg_v2.contains("secret"));
        assert!(!dbg_v2.contains("SECRET_TITLE_V2"));
        assert!(dbg_v2.contains("path_len"));
        assert!(dbg_v2.contains("title_len"));

        let v3 = WorkspaceRecord {
            title: "SECRET_TITLE_V3".to_string(),
            default_environment_id: EnvironmentId::new("env-1").unwrap(),
            session_ids: vec![],
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        };
        let dbg_v3 = format!("{v3:?}");
        assert!(!dbg_v3.contains("SECRET_TITLE_V3"));
        assert!(dbg_v3.contains("title_len"));

        let act = SessionActivityItem {
            id: "job-1".to_string(),
            label: Some("SECRET_JOB_LABEL".to_string()),
        };
        let dbg_act = format!("{act:?}");
        assert!(!dbg_act.contains("SECRET_JOB_LABEL"));
        assert!(dbg_act.contains("label_len"));
    }

    #[test]
    fn capacity_caps_reject_oversized_collections_fail_closed() {
        // Deletion headers cap (Bar v2 DoS protection).
        let root = sid("root");
        let too_many_headers: Vec<SessionLineageHeader> = (0..=MAX_DELETION_HEADERS)
            .map(|_| hdr("x", None, None))
            .collect();
        let del_err = collect_deletion_set(&root, &too_many_headers).unwrap_err();
        assert_eq!(del_err.code, WorkspaceErrorCode::CapacityExceeded);
        assert_eq!(del_err.into_harness_error().code, ErrorCode::InvalidInput);

        // EnvironmentRecord empty & oversized resource lists.
        let empty_env = EnvironmentRecord {
            resources: vec![],
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        };
        let empty_err = validate_environment_record(&empty_env).unwrap_err();
        assert_eq!(empty_err.code, WorkspaceErrorCode::InvalidRecord);
        assert_eq!(empty_err.into_harness_error().code, ErrorCode::CorruptLog);

        let huge_env = EnvironmentRecord {
            resources: (0..=MAX_ENVIRONMENT_RESOURCES)
                .map(|_| EnvironmentResource::dir("/d"))
                .collect(),
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        };
        assert_eq!(
            validate_environment_record(&huge_env).unwrap_err().code,
            WorkspaceErrorCode::CapacityExceeded
        );

        // WorkspaceDomainState oversized workspaceIds.
        let mut huge_state = WorkspaceDomainState::initial();
        huge_state.workspace_ids = (0..=MAX_WORKSPACES)
            .map(|_| WorkspaceId::new("w").unwrap())
            .collect();
        assert_eq!(
            validate_workspace_domain_state(&huge_state)
                .unwrap_err()
                .code,
            WorkspaceErrorCode::CapacityExceeded
        );
    }
}
