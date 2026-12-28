//! Pure-`std` types, schema builder, validation, projection, and rendering for `present`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/tool-present/src/types.ts:1-17`
//!     (`PresentedFile`, `'deliverables/presented'` event shape)
//!   - `upstream/dsh/packages/deliverables/tool-present/src/index.ts:12-110`
//!     (`name`, `Config`, `inject`, `apply`, tool schema, `output.render`, `execute`,
//!     `pending` WeakMap delivery commit on final non-error `tools/result`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `FsEntryType`, `RenderedTextBlock`)
//!   - `upstream/blood-guide/effects.txt:5-23` (zero FS/Cordis I/O; filesystem metadata probes
//!     and turn boundaries are caller-injected plain data)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON via `harness-types`, checked byte
//!     arithmetic, count/byte DoS caps, zero panics)

use std::collections::BTreeMap;
use std::fmt;

use harness_types::{
    encode_json_with_options, parse_json_with_limits, JsonEncodeOptions, JsonErrorKind, JsonLimits,
    JsonValue, ToolCallId, DEFAULT_MAX_JSON_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_JSON_NODES,
};

use crate::error::{ToolPresentError, ToolPresentErrorCode};

/// Stable Loader identity (`index.ts:12`).
pub const PLUGIN_NAME: &str = "tool-present";

/// Registered tool name (`index.ts:39`).
pub const TOOL_NAME: &str = "present";

/// Durable Session event name (`types.ts:15`, `index.ts:106`).
pub const EVENT_TYPE_PRESENTED: &str = "deliverables/presented";

/// Services injected by the Cordis plugin (`index.ts:26`).
pub const INJECT_SERVICES: [&str; 4] = ["tools", "fs", "agents", "workingDirectory"];

/// Default per-call delivery limit (`index.ts:22`).
pub const DEFAULT_MAX_FILES: usize = 8;

/// Prompt-recommended per-call count below the enforced `maxFiles` ceiling (`index.ts:47-48`).
pub const RECOMMENDED_MAX_FILES: usize = 4;

/// Verbatim tool description (`index.ts:40-44`).
pub const TOOL_DESCRIPTION: &str = "Declare existing files as final deliverables for the user. Hosts may show presented files only after your turn ends, so call it once the files are final. If the user needs to review files earlier, such as before a tool call that waits for their answer, link them in your message instead. Use it when the user needs a separate file, especially Office documents, spreadsheets, and slide decks; prefer your final response when that suffices. The user opens the current files; their contents are not copied.";

/// Verbatim `files` parameter description (`index.ts:48`).
pub const FILES_PARAM_DESCRIPTION: &str =
    "Usually the 1-2 most important deliverables; at most 4 per call.";

/// Verbatim `files[].path` parameter description (`index.ts:52`).
pub const PATH_PARAM_DESCRIPTION: &str =
    "Path of an existing regular file. Relative paths use the Session working directory.";

/// Verbatim `files[].description` parameter description (`index.ts:53`).
pub const DESCRIPTION_PARAM_DESCRIPTION: &str = "Brief description for the user.";

/// Maximum `maxFiles` accepted in [`PresentToolConfig`] (Bar v2 DoS cap).
pub const MAX_FILES_CONFIG_CAP: usize = 1_024;

/// Maximum UTF-8 byte length of a single file path (Bar v2 DoS cap).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum UTF-8 byte length of a single description (Bar v2 DoS cap).
pub const MAX_DESCRIPTION_BYTES: usize = 4_096;

/// Maximum JSON argument document byte length (`harness-types` default).
pub const MAX_JSON_BYTES: usize = DEFAULT_MAX_JSON_BYTES;

/// Maximum JSON container nesting depth (`harness-types` default).
pub const MAX_JSON_DEPTH: usize = DEFAULT_MAX_JSON_DEPTH;

/// Maximum JSON parsed node count (`harness-types` default).
pub const MAX_JSON_NODES: usize = DEFAULT_MAX_JSON_NODES;

/// Maximum UTF-8 byte length of a rendered result text block (Bar v2 DoS cap).
pub const MAX_RENDER_BYTES: usize = 262_144;

/// Maximum concurrently tracked pending deliveries in [`PendingDeliveryTracker`] (Bar v2 DoS cap).
pub const MAX_PENDING_DELIVERIES: usize = 1_024;

/// JavaScript `Number.MAX_SAFE_INTEGER` (`2^53 - 1`, `index.ts:34`).
pub const JS_MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// Per-call delivery limit (`index.ts:15-23,34-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentToolConfig {
    /// Maximum number of files allowed in a single `present` call.
    pub max_files: usize,
}

impl Default for PresentToolConfig {
    fn default() -> Self {
        Self {
            max_files: DEFAULT_MAX_FILES,
        }
    }
}

impl PresentToolConfig {
    /// Construct and validate a [`PresentToolConfig`] from a `usize` (`index.ts:34-36`).
    pub fn new(max_files: usize) -> Result<Self, ToolPresentError> {
        if max_files == 0 || max_files > MAX_FILES_CONFIG_CAP {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::InvalidConfig,
                "present requires a positive integer maxFiles",
                format!("integer in 1..={MAX_FILES_CONFIG_CAP}"),
                format!("max_files={max_files}"),
                "harness-tool-present::types::PresentToolConfig::new (index.ts:34-36)",
                "set max_files to a positive integer within the supported cap",
            ));
        }
        Ok(Self { max_files })
    }

    /// Validate a raw JS-style numeric `maxFiles` value (`index.ts:34-36`, `present.spec.ts:163-169`).
    pub fn from_raw_f64(raw: f64) -> Result<Self, ToolPresentError> {
        if !raw.is_finite()
            || raw.fract() != 0.0
            || raw < 1.0
            || raw > JS_MAX_SAFE_INTEGER as f64
        {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::InvalidConfig,
                "present requires a positive integer maxFiles",
                "positive safe integer",
                "non-positive, fractional, or non-finite maxFiles",
                "harness-tool-present::types::PresentToolConfig::from_raw_f64 (index.ts:34-36)",
                "supply a positive safe integer maxFiles",
            ));
        }
        let as_u64 = raw as u64;
        let as_usize = usize::try_from(as_u64).map_err(|_| {
            ToolPresentError::new(
                ToolPresentErrorCode::InvalidConfig,
                "present requires a positive integer maxFiles",
                format!("integer in 1..={MAX_FILES_CONFIG_CAP}"),
                format!("max_files={as_u64}"),
                "harness-tool-present::types::PresentToolConfig::from_raw_f64 (index.ts:34-36)",
                "reduce maxFiles below MAX_FILES_CONFIG_CAP",
            )
        })?;
        Self::new(as_usize)
    }
}

/// A declared filesystem file whose current contents remain at its source path (`types.ts:5-10`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedFile {
    /// Original absolute path or path relative to the Session working directory (input), or
    /// canonicalized process path (projected output).
    pub path: String,
    /// Optional description supplied by the model.
    pub description: Option<String>,
}

impl PresentedFile {
    /// Construct a [`PresentedFile`] without a description.
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            description: None,
        }
    }

    /// Attach a brief description for the user.
    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

impl fmt::Debug for PresentedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedFile")
            .field("path_bytes", &self.path.len())
            .field(
                "description_bytes",
                &self.description.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Parsed arguments to the `present` tool (`index.ts:45-56`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresentToolArgs {
    /// Requested deliverable file entries.
    pub files: Vec<PresentedFile>,
}

impl fmt::Debug for PresentToolArgs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentToolArgs")
            .field("file_count", &self.files.len())
            .finish()
    }
}

/// Caller-injected execution context for `present` (`index.ts:79-83`, `present.spec.ts:171-185`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresentExecutionContext {
    /// Whether an agent Session is attached (`exec.agent !== undefined`, `index.ts:79`).
    pub has_agent: bool,
    /// Active turn number when an open turn exists (`boundary.openTurnStartSeq !== null`, `index.ts:80-81`).
    pub open_turn: Option<u64>,
    /// Whether the Session has an ensured working directory (`index.ts:83`, `present.spec.ts:181-184`).
    pub has_workspace: bool,
}

impl PresentExecutionContext {
    /// Construct an execution context with an active agent, open turn, and workspace.
    pub const fn open(turn: u64) -> Self {
        Self {
            has_agent: true,
            open_turn: Some(turn),
            has_workspace: true,
        }
    }
}

/// Filesystem entry classification returned by `lstat`/`stat` probes (`index.ts:88-92`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FsEntryType {
    /// Regular file (`entry.type === 'file'`).
    File,
    /// Directory.
    Directory,
    /// Symbolic link (rejected on final component by `lstat`, `present.spec.ts:200-206`).
    Symlink,
    /// Other non-regular filesystem entry (FIFO, socket, device).
    Other,
}

/// Caller-injected filesystem probe outcome for one requested deliverable (`index.ts:88-93`).
#[derive(Clone, PartialEq, Eq)]
pub enum FsProbeOutcome {
    /// Probe succeeded with `lstat`, resolved process path, and `stat` results.
    Probed {
        /// Result of `fs.lstat(file.path, { cwd })` (`None` if entry did not exist at lstat time).
        lstat_type: Option<FsEntryType>,
        /// Process path returned by `fs.processPath(fs.resolve(file.path, { cwd }))`.
        resolved_process_path: String,
        /// Result of `fs.stat(target)` (`None` if file not found).
        stat_type: Option<FsEntryType>,
    },
    /// Filesystem provider denied access (`FS_PERMISSION_DENIED`, `README.md:30`).
    PermissionDenied,
}

impl fmt::Debug for FsProbeOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Probed {
                lstat_type,
                resolved_process_path,
                stat_type,
            } => f
                .debug_struct("FsProbeOutcome::Probed")
                .field("lstat_type", lstat_type)
                .field("resolved_path_bytes", &resolved_process_path.len())
                .field("stat_type", stat_type)
                .finish(),
            Self::PermissionDenied => f.write_str("FsProbeOutcome::PermissionDenied"),
        }
    }
}

/// Structured output returned by `present` (`index.ts:58-73,97`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresentToolOutput {
    /// Turn number owning the declared deliverables.
    pub turn: u64,
    /// Projected deliverables with resolved process paths.
    pub files: Vec<PresentedFile>,
}

impl fmt::Debug for PresentToolOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentToolOutput")
            .field("turn", &self.turn)
            .field("file_count", &self.files.len())
            .finish()
    }
}

/// Durable `'deliverables/presented'` Session event payload (`types.ts:15`, `index.ts:106-108`).
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedEvent {
    /// Turn number in which the deliverables were declared.
    pub turn: u64,
    /// Originating tool call ID.
    pub call_id: ToolCallId,
    /// Declared deliverable entries.
    pub files: Vec<PresentedFile>,
}

impl fmt::Debug for PresentedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedEvent")
            .field("turn", &self.turn)
            .field("call_id_bytes", &self.call_id.as_str().len())
            .field("file_count", &self.files.len())
            .finish()
    }
}

/// Rendered text content block returned by `output.render` (`index.ts:74`).
#[derive(Clone, PartialEq, Eq)]
pub enum RenderedTextBlock {
    /// `{ type: 'text', text }` content block.
    Text(String),
}

impl fmt::Debug for RenderedTextBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => f
                .debug_struct("RenderedTextBlock::Text")
                .field("text_bytes", &text.len())
                .finish(),
        }
    }
}

/// Declarative tool schema descriptor for `present` (`index.ts:38-75`).
#[derive(Clone, PartialEq)]
pub struct PresentToolSchema {
    /// Tool name (`"present"`).
    pub name: &'static str,
    /// Static model-facing description.
    pub description: &'static str,
    /// JSON Schema for tool input parameters.
    pub parameters: JsonValue,
    /// JSON Schema for tool structured output.
    pub output_schema: JsonValue,
}

impl fmt::Debug for PresentToolSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentToolSchema")
            .field("name", &self.name)
            .field("description_bytes", &self.description.len())
            .finish()
    }
}

/// Build the static `present` tool schema (`index.ts:38-75`).
pub fn build_tool_schema() -> PresentToolSchema {
    let mut path_prop = BTreeMap::new();
    path_prop.insert("type".to_owned(), JsonValue::String("string".to_owned()));
    path_prop.insert(
        "description".to_owned(),
        JsonValue::String(PATH_PARAM_DESCRIPTION.to_owned()),
    );

    let mut desc_prop = BTreeMap::new();
    desc_prop.insert("type".to_owned(), JsonValue::String("string".to_owned()));
    desc_prop.insert(
        "description".to_owned(),
        JsonValue::String(DESCRIPTION_PARAM_DESCRIPTION.to_owned()),
    );

    let mut item_props = BTreeMap::new();
    item_props.insert("path".to_owned(), JsonValue::Object(path_prop));
    item_props.insert("description".to_owned(), JsonValue::Object(desc_prop));

    let mut item_schema = BTreeMap::new();
    item_schema.insert("type".to_owned(), JsonValue::String("object".to_owned()));
    item_schema.insert("additionalProperties".to_owned(), JsonValue::Bool(false));
    item_schema.insert("properties".to_owned(), JsonValue::Object(item_props));
    item_schema.insert(
        "required".to_owned(),
        JsonValue::Array(vec![JsonValue::String("path".to_owned())]),
    );

    let mut files_prop = BTreeMap::new();
    files_prop.insert("type".to_owned(), JsonValue::String("array".to_owned()));
    files_prop.insert(
        "description".to_owned(),
        JsonValue::String(FILES_PARAM_DESCRIPTION.to_owned()),
    );
    files_prop.insert("items".to_owned(), JsonValue::Object(item_schema));

    let mut params_props = BTreeMap::new();
    params_props.insert("files".to_owned(), JsonValue::Object(files_prop));

    let mut parameters = BTreeMap::new();
    parameters.insert("type".to_owned(), JsonValue::String("object".to_owned()));
    parameters.insert("additionalProperties".to_owned(), JsonValue::Bool(false));
    parameters.insert("properties".to_owned(), JsonValue::Object(params_props));
    parameters.insert(
        "required".to_owned(),
        JsonValue::Array(vec![JsonValue::String("files".to_owned())]),
    );

    // Output schema (`index.ts:58-73`)
    let mut out_path = BTreeMap::new();
    out_path.insert("type".to_owned(), JsonValue::String("string".to_owned()));
    let mut out_desc = BTreeMap::new();
    out_desc.insert("type".to_owned(), JsonValue::String("string".to_owned()));
    let mut out_item_props = BTreeMap::new();
    out_item_props.insert("path".to_owned(), JsonValue::Object(out_path));
    out_item_props.insert("description".to_owned(), JsonValue::Object(out_desc));

    let mut out_item = BTreeMap::new();
    out_item.insert("type".to_owned(), JsonValue::String("object".to_owned()));
    out_item.insert("additionalProperties".to_owned(), JsonValue::Bool(false));
    out_item.insert("properties".to_owned(), JsonValue::Object(out_item_props));
    out_item.insert(
        "required".to_owned(),
        JsonValue::Array(vec![JsonValue::String("path".to_owned())]),
    );

    let mut out_files = BTreeMap::new();
    out_files.insert("type".to_owned(), JsonValue::String("array".to_owned()));
    out_files.insert("items".to_owned(), JsonValue::Object(out_item));

    let mut out_turn = BTreeMap::new();
    out_turn.insert("type".to_owned(), JsonValue::String("integer".to_owned()));

    let mut out_props = BTreeMap::new();
    out_props.insert("turn".to_owned(), JsonValue::Object(out_turn));
    out_props.insert("files".to_owned(), JsonValue::Object(out_files));

    let mut output_schema = BTreeMap::new();
    output_schema.insert("type".to_owned(), JsonValue::String("object".to_owned()));
    output_schema.insert("additionalProperties".to_owned(), JsonValue::Bool(false));
    output_schema.insert("properties".to_owned(), JsonValue::Object(out_props));
    output_schema.insert(
        "required".to_owned(),
        JsonValue::Array(vec![
            JsonValue::String("turn".to_owned()),
            JsonValue::String("files".to_owned()),
        ]),
    );

    PresentToolSchema {
        name: TOOL_NAME,
        description: TOOL_DESCRIPTION,
        parameters: JsonValue::Object(parameters),
        output_schema: JsonValue::Object(output_schema),
    }
}

/// Parse and structurally validate JSON tool arguments for `present`
/// (`index.ts:45-56`, `built-errors.e2e.ts:46-52`).
pub fn parse_present_args_json(raw: &str) -> Result<PresentToolArgs, ToolPresentError> {
    let limits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_JSON_BYTES);
    let value = parse_json_with_limits(raw, limits).map_err(|err| {
        let code = match err.kind {
            JsonErrorKind::ByteLimitExceeded { .. }
            | JsonErrorKind::DepthLimitExceeded { .. }
            | JsonErrorKind::NodeLimitExceeded { .. } => ToolPresentErrorCode::LimitExceeded,
            _ => ToolPresentErrorCode::InvalidArgs,
        };
        ToolPresentError::new(
            code,
            "invalid JSON arguments for present",
            "valid bounded JSON object with files array",
            format!("{:?}", err.kind),
            "harness-tool-present::types::parse_present_args_json (index.ts:45-56)",
            "pass a JSON object matching the present parameter schema",
        )
    })?;

    let root = value.as_object().ok_or_else(|| {
        ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            "present arguments must be a JSON object",
            "JSON object",
            "non-object JSON value",
            "harness-tool-present::types::parse_present_args_json (index.ts:45-56)",
            "wrap arguments in a JSON object with a files field",
        )
    })?;

    for key in root.keys() {
        if key != "files" {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::InvalidArgs,
                "unexpected top-level argument for present",
                "only the files property",
                "unknown property present",
                "harness-tool-present::types::parse_present_args_json (index.ts:45-56)",
                "remove unknown properties from present arguments",
            ));
        }
    }

    let files_val = root.get("files").ok_or_else(|| {
        ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            "present requires a files array",
            "required property files",
            "missing files property",
            "harness-tool-present::types::parse_present_args_json (index.ts:46)",
            "provide a files array with 1 or more file descriptors",
        )
    })?;

    let items = files_val.as_array().ok_or_else(|| {
        ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            "present files parameter must be an array",
            "JSON array",
            "non-array files value",
            "harness-tool-present::types::parse_present_args_json (index.ts:46)",
            "pass files as a JSON array of objects",
        )
    })?;

    if items.len() > MAX_FILES_CONFIG_CAP {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "present files array exceeds structural cap",
            format!("at most {MAX_FILES_CONFIG_CAP} entries"),
            format!("{} entries", items.len()),
            "harness-tool-present::types::parse_present_args_json (Bar v2)",
            "reduce the number of files in a single present call",
        ));
    }

    let mut files = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let obj = item.as_object().ok_or_else(|| {
            ToolPresentError::new(
                ToolPresentErrorCode::InvalidArgs,
                "present file entry must be an object",
                "JSON object with path and optional description",
                format!("non-object entry at index {idx}"),
                "harness-tool-present::types::parse_present_args_json (index.ts:50)",
                "represent each deliverable as an object with a string path",
            )
        })?;

        for key in obj.keys() {
            if key != "path" && key != "description" {
                return Err(ToolPresentError::new(
                    ToolPresentErrorCode::InvalidArgs,
                    "unexpected property in present file entry",
                    "only path and optional description (additionalProperties: false)",
                    format!("unknown property at files[{idx}]"),
                    "harness-tool-present::types::parse_present_args_json (index.ts:50)",
                    "remove extra properties from file entries",
                ));
            }
        }

        let path = match obj.get("path") {
            Some(JsonValue::String(s)) => s.clone(),
            _ => {
                return Err(ToolPresentError::new(
                    ToolPresentErrorCode::InvalidArgs,
                    "present file path must be a string",
                    "required string path",
                    format!("missing or non-string path at files[{idx}]"),
                    "harness-tool-present::types::parse_present_args_json (index.ts:52)",
                    "set path to a non-empty string",
                ));
            }
        };

        let description = match obj.get("description") {
            None => None,
            Some(JsonValue::String(s)) => Some(s.clone()),
            Some(_) => {
                return Err(ToolPresentError::new(
                    ToolPresentErrorCode::InvalidArgs,
                    "present file description must be a string when supplied",
                    "optional string description",
                    format!("non-string description at files[{idx}]"),
                    "harness-tool-present::types::parse_present_args_json (index.ts:53)",
                    "set description to a string or omit it",
                ));
            }
        };

        validate_single_entry_bounds(&path, description.as_deref(), idx)?;
        files.push(PresentedFile { path, description });
    }

    Ok(PresentToolArgs { files })
}

fn validate_single_entry_bounds(
    path: &str,
    description: Option<&str>,
    idx: usize,
) -> Result<(), ToolPresentError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "present file path exceeds maximum byte length",
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("files[{idx}].path is {} bytes", path.len()),
            "harness-tool-present::types::validate_single_entry_bounds (Bar v2)",
            "shorten the file path within MAX_PATH_BYTES",
        ));
    }
    if path.as_bytes().contains(&0) {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            "present file path must not contain NUL bytes",
            "path without NUL bytes",
            format!("NUL byte in files[{idx}].path"),
            "harness-tool-present::types::validate_single_entry_bounds (Bar v2)",
            "remove NUL bytes from the file path",
        ));
    }
    if let Some(desc) = description {
        if desc.len() > MAX_DESCRIPTION_BYTES {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::LimitExceeded,
                "present file description exceeds maximum byte length",
                format!("description <= {MAX_DESCRIPTION_BYTES} bytes"),
                format!("files[{idx}].description is {} bytes", desc.len()),
                "harness-tool-present::types::validate_single_entry_bounds (Bar v2)",
                "shorten the file description within MAX_DESCRIPTION_BYTES",
            ));
        }
        if desc.as_bytes().contains(&0) {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::InvalidArgs,
                "present file description must not contain NUL bytes",
                "description without NUL bytes",
                format!("NUL byte in files[{idx}].description"),
                "harness-tool-present::types::validate_single_entry_bounds (Bar v2)",
                "remove NUL bytes from the description",
            ));
        }
    }
    Ok(())
}

/// Validate execution preconditions (`index.ts:79-83`, `present.spec.ts:171-185`).
pub fn validate_execution_context(ctx: &PresentExecutionContext) -> Result<u64, ToolPresentError> {
    if !ctx.has_agent {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::ToolContextUnavailable,
            "present requires an agent Session",
            "attached agent session",
            "detached execution without agent",
            "harness-tool-present::types::validate_execution_context (index.ts:79)",
            "invoke present from an active agent session",
        ));
    }
    let turn = ctx.open_turn.ok_or_else(|| {
        ToolPresentError::new(
            ToolPresentErrorCode::ToolContextUnavailable,
            "present requires an open turn",
            "open turn boundary",
            "closed turn (openTurnStartSeq == null)",
            "harness-tool-present::types::validate_execution_context (index.ts:80-81)",
            "call present only while a turn is open",
        )
    })?;
    if !ctx.has_workspace {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::ToolContextUnavailable,
            "present requires a Session workspace",
            "configured working directory",
            "session without workspace",
            "harness-tool-present::types::validate_execution_context (index.ts:83)",
            "configure a Session working directory before calling present",
        ));
    }
    Ok(turn)
}

/// Validate `present` arguments against configured deployment limits (`index.ts:82,87`).
pub fn validate_present_args(
    config: &PresentToolConfig,
    args: &PresentToolArgs,
) -> Result<(), ToolPresentError> {
    let _ = PresentToolConfig::new(config.max_files)?;
    if args.files.is_empty() || args.files.len() > config.max_files {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            format!("present accepts 1 to {} files", config.max_files),
            format!("1..={} files", config.max_files),
            format!("{} files", args.files.len()),
            "harness-tool-present::types::validate_present_args (index.ts:82)",
            "supply between 1 and config.max_files file entries",
        ));
    }
    for (idx, file) in args.files.iter().enumerate() {
        validate_single_entry_bounds(&file.path, file.description.as_deref(), idx)?;
        if file.path.trim().is_empty() {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::InvalidArgs,
                "present requires a non-empty file path",
                "non-blank file path",
                format!("empty or whitespace-only files[{idx}].path"),
                "harness-tool-present::types::validate_present_args (index.ts:87)",
                "provide a path to an existing regular file",
            ));
        }
    }
    Ok(())
}

/// Validate context, arguments, and caller-injected filesystem probes, projecting the final
/// [`PresentToolOutput`] (`index.ts:78-97`).
///
/// Mirrors the exact two-step check in `index.ts:88-93`:
/// 1. If `lstat` found an entry whose type is not [`FsEntryType::File`] (including a final
///    symlink or directory), reject with `FS_NOT_REGULAR_FILE`.
/// 2. If `stat` on the resolved target is `None`, reject with `FS_NOT_FOUND`.
/// 3. If `stat` found a non-regular entry (e.g. replaced by a directory), reject with
///    `FS_NOT_REGULAR_FILE`.
pub fn project_deliverables(
    config: &PresentToolConfig,
    ctx: &PresentExecutionContext,
    args: &PresentToolArgs,
    probes: &[FsProbeOutcome],
) -> Result<PresentToolOutput, ToolPresentError> {
    let turn = validate_execution_context(ctx)?;
    validate_present_args(config, args)?;

    if probes.len() != args.files.len() {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::InvalidArgs,
            "filesystem probe count must match requested files count",
            format!("{} probe outcomes", args.files.len()),
            format!("{} probe outcomes", probes.len()),
            "harness-tool-present::types::project_deliverables (index.ts:86-94)",
            "supply exactly one FsProbeOutcome per entry in args.files",
        ));
    }

    let mut projected = Vec::with_capacity(args.files.len());
    for (idx, (file, probe)) in args.files.iter().zip(probes.iter()).enumerate() {
        match probe {
            FsProbeOutcome::PermissionDenied => {
                return Err(ToolPresentError::new(
                    ToolPresentErrorCode::FsPermissionDenied,
                    "cannot present file: permission denied",
                    "readable regular file",
                    format!("files[{idx}] denied by filesystem provider"),
                    "harness-tool-present::types::project_deliverables (README.md:30)",
                    "present a file accessible through the Session filesystem",
                ));
            }
            FsProbeOutcome::Probed {
                lstat_type,
                resolved_process_path,
                stat_type,
            } => {
                if let Some(entry_type) = lstat_type {
                    if *entry_type != FsEntryType::File {
                        return Err(ToolPresentError::new(
                            ToolPresentErrorCode::FsNotRegularFile,
                            "cannot present path: not a regular file",
                            "regular file at final path component",
                            format!("files[{idx}] lstat type is {entry_type:?}"),
                            "harness-tool-present::types::project_deliverables (index.ts:89)",
                            "present a regular file rather than a directory or final symlink",
                        ));
                    }
                }
                match stat_type {
                    None => {
                        return Err(ToolPresentError::new(
                            ToolPresentErrorCode::FsNotFound,
                            "cannot present path: file not found. Check the path, create the file if needed, and retry.",
                            "existing regular file",
                            format!("files[{idx}] not found"),
                            "harness-tool-present::types::project_deliverables (index.ts:91)",
                            "check the path, create the file if needed, and retry",
                        ));
                    }
                    Some(FsEntryType::File) => {}
                    Some(other) => {
                        return Err(ToolPresentError::new(
                            ToolPresentErrorCode::FsNotRegularFile,
                            "cannot present path: not a regular file",
                            "regular file",
                            format!("files[{idx}] stat type is {other:?}"),
                            "harness-tool-present::types::project_deliverables (index.ts:92)",
                            "present a regular file rather than a directory or special file",
                        ));
                    }
                }
                if resolved_process_path.trim().is_empty()
                    || resolved_process_path.len() > MAX_PATH_BYTES
                    || resolved_process_path.as_bytes().contains(&0)
                {
                    return Err(ToolPresentError::new(
                        ToolPresentErrorCode::InvalidArgs,
                        "resolved process path is empty, contains NUL, or exceeds byte cap",
                        format!("non-empty NUL-free path <= {MAX_PATH_BYTES} bytes"),
                        format!(
                            "files[{idx}] resolved_process_path len={}",
                            resolved_process_path.len()
                        ),
                        "harness-tool-present::types::project_deliverables (index.ts:93)",
                        "return a valid resolved process path from the host filesystem",
                    ));
                }
                projected.push(PresentedFile {
                    path: resolved_process_path.clone(),
                    description: file.description.clone(),
                });
            }
        }
    }

    Ok(PresentToolOutput {
        turn,
        files: projected,
    })
}

/// Render [`PresentToolOutput`] into model-visible text blocks (`index.ts:74`).
///
/// Format: one `"Presented <path>"` line per delivered file, joined by `"\n"`.
pub fn render_present_result(
    output: &PresentToolOutput,
) -> Result<Vec<RenderedTextBlock>, ToolPresentError> {
    if output.files.len() > MAX_FILES_CONFIG_CAP {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "present output file count exceeds structural cap",
            format!("at most {MAX_FILES_CONFIG_CAP} files"),
            format!("{} files", output.files.len()),
            "harness-tool-present::types::render_present_result (Bar v2)",
            "bound output file count within MAX_FILES_CONFIG_CAP",
        ));
    }

    let prefix_len = "Presented ".len();
    let mut total_bytes: usize = 0;
    for (idx, file) in output.files.iter().enumerate() {
        let sep = if idx > 0 { 1 } else { 0 };
        total_bytes = total_bytes
            .checked_add(sep)
            .and_then(|n| n.checked_add(prefix_len))
            .and_then(|n| n.checked_add(file.path.len()))
            .ok_or_else(|| {
                ToolPresentError::new(
                    ToolPresentErrorCode::LimitExceeded,
                    "rendered present output size overflowed",
                    format!("rendered length <= {MAX_RENDER_BYTES} bytes"),
                    "usize overflow",
                    "harness-tool-present::types::render_present_result (Bar v2)",
                    "reduce number or length of presented paths",
                )
            })?;
        if total_bytes > MAX_RENDER_BYTES {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::LimitExceeded,
                "rendered present output exceeds maximum byte length",
                format!("rendered length <= {MAX_RENDER_BYTES} bytes"),
                format!("{total_bytes} bytes"),
                "harness-tool-present::types::render_present_result (Bar v2)",
                "reduce number or length of presented paths",
            ));
        }
    }

    let mut rendered = String::with_capacity(total_bytes);
    for (idx, file) in output.files.iter().enumerate() {
        if idx > 0 {
            rendered.push('\n');
        }
        rendered.push_str("Presented ");
        rendered.push_str(&file.path);
    }
    Ok(vec![RenderedTextBlock::Text(rendered)])
}

/// Encode [`PresentToolOutput`] as compact JSON matching `output.schema` (`index.ts:58-73`).
pub fn render_present_output_json(output: &PresentToolOutput) -> Result<String, ToolPresentError> {
    if output.files.len() > MAX_FILES_CONFIG_CAP {
        return Err(ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "present output file count exceeds structural cap",
            format!("at most {MAX_FILES_CONFIG_CAP} files"),
            format!("{} files", output.files.len()),
            "harness-tool-present::types::render_present_output_json (Bar v2)",
            "bound output file count within MAX_FILES_CONFIG_CAP",
        ));
    }

    let mut arr = Vec::with_capacity(output.files.len());
    for file in &output.files {
        let mut entry = BTreeMap::new();
        entry.insert("path".to_owned(), JsonValue::String(file.path.clone()));
        if let Some(desc) = &file.description {
            entry.insert("description".to_owned(), JsonValue::String(desc.clone()));
        }
        arr.push(JsonValue::Object(entry));
    }

    let turn = i64::try_from(output.turn).map_err(|_| {
        ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "present output turn exceeds JSON integer range",
            "turn <= i64::MAX",
            format!("turn={}", output.turn),
            "harness-tool-present::types::render_present_output_json (index.ts:58-73)",
            "bound turn within the JS safe-integer range",
        )
    })?;
    let mut root = BTreeMap::new();
    root.insert("turn".to_owned(), JsonValue::Int(turn));
    root.insert("files".to_owned(), JsonValue::Array(arr));

    encode_json_with_options(
        &JsonValue::Object(root),
        JsonEncodeOptions::new(MAX_JSON_DEPTH, MAX_JSON_BYTES),
    )
    .map_err(|err| {
        ToolPresentError::new(
            ToolPresentErrorCode::LimitExceeded,
            "failed to serialize present output JSON within bounds",
            format!("JSON <= {MAX_JSON_BYTES} bytes"),
            format!("{:?}", err.kind),
            "harness-tool-present::types::render_present_output_json (index.ts:58-73)",
            "reduce payload size within MAX_JSON_BYTES",
        )
    })
}

/// Pure-logic tracker mirroring the per-instance `pending` WeakMap (`index.ts:37,96,100-109`).
///
/// Guarantees:
/// - Only executions registered by *this* plugin instance emit `'deliverables/presented'`
///   (`present.spec.ts:94-112`).
/// - Each execution settles at most once (`present.spec.ts:114-121`).
/// - Errored or post-execute-blocked tool results emit nothing (`present.spec.ts:123-132`).
#[derive(Default)]
pub struct PendingDeliveryTracker {
    pending: BTreeMap<String, PresentToolOutput>,
}

impl PendingDeliveryTracker {
    /// Construct an empty pending delivery tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently pending deliveries awaiting `tools/result`.
    pub fn len(&self) -> usize {
        self.pending.len()
    }

    /// Whether no deliveries are currently pending.
    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    /// Stage a successful `execute` projection for `call_id` (`index.ts:96`).
    pub fn stage(
        &mut self,
        call_id: &ToolCallId,
        output: PresentToolOutput,
    ) -> Result<(), ToolPresentError> {
        let key = call_id.as_str();
        if !self.pending.contains_key(key) && self.pending.len() >= MAX_PENDING_DELIVERIES {
            return Err(ToolPresentError::new(
                ToolPresentErrorCode::LimitExceeded,
                "pending delivery tracker reached capacity",
                format!("at most {MAX_PENDING_DELIVERIES} pending calls"),
                format!("{} pending calls", self.pending.len()),
                "harness-tool-present::types::PendingDeliveryTracker::stage (Bar v2)",
                "settle pending calls before staging new deliveries",
            ));
        }
        self.pending.insert(key.to_owned(), output);
        Ok(())
    }

    /// Settle a pending delivery on final `tools/result` (`index.ts:100-109`).
    ///
    /// Always removes the entry if present; returns `Some(PresentedEvent)` only when the call was
    /// staged by this tracker and `is_error == false`.
    pub fn settle(&mut self, call_id: &ToolCallId, is_error: bool) -> Option<PresentedEvent> {
        let delivery = self.pending.remove(call_id.as_str())?;
        if is_error {
            return None;
        }
        Some(PresentedEvent {
            turn: delivery.turn,
            call_id: call_id.clone(),
            files: delivery.files,
        })
    }
}

impl fmt::Debug for PendingDeliveryTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingDeliveryTracker")
            .field("pending_count", &self.pending.len())
            .finish()
    }
}
