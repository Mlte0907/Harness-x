//! Pure argument validation and replay-safe presentation for the read-only `cordis_inspect` tool
//! (`upstream/dsh/packages/extensions/tool-cordis/src/index.ts:1-60` and `src/present.ts:1-13`).

use harness_caps::Cap;

use crate::error::ExtensionsError;
use crate::inspect::{MAX_INSPECT_ID_BYTES, MAX_INSPECT_INPUT_BYTES};
use crate::types::CordisInspectPlatform;

/// Tool name registered by `tool-cordis` (`tool-cordis/src/index.ts:24`).
pub const CORDIS_INSPECT_TOOL_NAME: &str = "cordis_inspect";

/// Tool description registered by `tool-cordis` (`tool-cordis/src/index.ts:26-28`).
pub const CORDIS_INSPECT_TOOL_DESCRIPTION: &str = "Inspect runtime APIs before writing or configuring plugins. Omit query to discover providers, methods, and input schemas; then query an exact entry from that directory. Read-only: cannot invoke business Service methods or modify the runtime. Client queries require a connected page.";

/// `cordis_inspect` is strictly read-only and declares no host capabilities
/// (`AGENTS.md` §4 Invariant #2, `tool-cordis/src/index.ts:26-28`).
pub fn cordis_inspect_declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Raw unvalidated `query` sub-object passed to `cordis_inspect` (`tool-cordis/src/index.ts:30-39`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawCordisInspectQuery {
    /// Target platform (`"host"` or `"client"`).
    pub platform: Option<String>,
    /// Provider ID from the directory.
    pub provider: Option<String>,
    /// Method name from the directory.
    pub method: Option<String>,
    /// Optional JSON text input matching the method's input schema.
    pub input: Option<String>,
    /// Any unknown/extra keys supplied alongside the known fields (`additionalProperties: false`).
    pub extra_fields: Vec<String>,
}

/// Raw unvalidated arguments passed to `cordis_inspect` (`tool-cordis/src/index.ts:29-40`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawCordisInspectArgs {
    /// Optional query target (`None` selects directory mode).
    pub query: Option<RawCordisInspectQuery>,
    /// Any unknown top-level keys (`additionalProperties: false`).
    pub extra_fields: Vec<String>,
}

/// Validated query target for `cordis_inspect` (`tool-cordis/src/index.ts:30-39`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCordisInspectQuery {
    /// Target platform.
    pub platform: CordisInspectPlatform,
    /// Non-empty provider ID.
    pub provider: String,
    /// Non-empty method name.
    pub method: String,
    /// Optional JSON input text within size cap.
    pub input: Option<String>,
}

/// Validated `cordis_inspect` call mode (`tool-cordis/src/index.ts:46-57`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CordisInspectArgs {
    /// Omit `query` to list all Host and Client inspect providers.
    Directory,
    /// Execute one exact read-only provider query.
    Query(ValidatedCordisInspectQuery),
}

/// Validate raw `cordis_inspect` tool arguments (`tool-cordis/src/index.ts:29-40`).
///
/// - Rejects unknown top-level or nested `query` fields (`additionalProperties: false`).
/// - `query: None` -> [`CordisInspectArgs::Directory`].
/// - `query: Some(_)` -> requires `platform` (`"host"` | `"client"`), non-empty `provider`,
///   non-empty `method`, and optional `input` within [`MAX_INSPECT_INPUT_BYTES`].
pub fn validate_cordis_inspect_args(
    raw: &RawCordisInspectArgs,
) -> Result<CordisInspectArgs, ExtensionsError> {
    let location =
        "harness-extensions::tool_cordis::validate_cordis_inspect_args (upstream: tool-cordis/src/index.ts:29-40)";
    if !raw.extra_fields.is_empty() {
        return Err(ExtensionsError::new(
            "EXT_UNKNOWN_ARG_FIELD",
            "only optional `query` field",
            format!("unexpected top-level field(s): {}", raw.extra_fields.join(", ")),
            location,
            "remove unknown top-level properties from cordis_inspect arguments",
        ));
    }

    let Some(query) = &raw.query else {
        return Ok(CordisInspectArgs::Directory);
    };

    if !query.extra_fields.is_empty() {
        return Err(ExtensionsError::new(
            "EXT_UNKNOWN_ARG_FIELD",
            "only `platform`, `provider`, `method`, and optional `input`",
            format!("unexpected query field(s): {}", query.extra_fields.join(", ")),
            location,
            "remove unknown properties from `query`",
        ));
    }

    let platform_raw = query.platform.as_deref().ok_or_else(|| {
        ExtensionsError::new(
            "EXT_MISSING_FIELD",
            "required `query.platform` (\"host\" or \"client\")",
            "missing `query.platform`",
            location,
            "supply `query.platform` as \"host\" or \"client\"",
        )
    })?;
    let platform = CordisInspectPlatform::parse(platform_raw)?;

    let provider_raw = query.provider.as_deref().ok_or_else(|| {
        ExtensionsError::new(
            "EXT_MISSING_FIELD",
            "required non-empty `query.provider`",
            "missing `query.provider`",
            location,
            "supply a provider ID from the cordis_inspect directory",
        )
    })?;
    if provider_raw.trim().is_empty() {
        return Err(ExtensionsError::new(
            "EXT_INVALID_FIELD",
            "non-empty `query.provider`",
            "empty `query.provider`",
            location,
            "supply a non-empty provider ID from the cordis_inspect directory",
        ));
    }
    if provider_raw.len() > MAX_INSPECT_ID_BYTES {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("`query.provider` <= {MAX_INSPECT_ID_BYTES} bytes"),
            format!("{} bytes", provider_raw.len()),
            location,
            "use a valid provider ID within length cap",
        ));
    }

    let method_raw = query.method.as_deref().ok_or_else(|| {
        ExtensionsError::new(
            "EXT_MISSING_FIELD",
            "required non-empty `query.method`",
            "missing `query.method`",
            location,
            "supply a method name from the cordis_inspect directory",
        )
    })?;
    if method_raw.trim().is_empty() {
        return Err(ExtensionsError::new(
            "EXT_INVALID_FIELD",
            "non-empty `query.method`",
            "empty `query.method`",
            location,
            "supply a non-empty method name from the cordis_inspect directory",
        ));
    }
    if method_raw.len() > MAX_INSPECT_ID_BYTES {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("`query.method` <= {MAX_INSPECT_ID_BYTES} bytes"),
            format!("{} bytes", method_raw.len()),
            location,
            "use a valid method name within length cap",
        ));
    }

    if let Some(ref input) = query.input {
        if input.len() > MAX_INSPECT_INPUT_BYTES {
            return Err(ExtensionsError::new(
                "EXT_LIMIT_EXCEEDED",
                format!("`query.input` <= {MAX_INSPECT_INPUT_BYTES} bytes"),
                format!("{} bytes", input.len()),
                location,
                "reduce `query.input` payload size",
            ));
        }
    }

    Ok(CordisInspectArgs::Query(ValidatedCordisInspectQuery {
        platform,
        provider: provider_raw.to_owned(),
        method: method_raw.to_owned(),
        input: query.input.clone(),
    }))
}

/// Replay-safe generic call presentation (`tool-cordis/src/present.ts:9-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CordisInspectCallView {
    /// Always `"generic"`.
    pub card: &'static str,
    /// Always `"read"`.
    pub kind: &'static str,
    /// Presentation title string.
    pub title: String,
}

/// Render the presentation title for a `cordis_inspect` tool call (`tool-cordis/src/present.ts:9-13`).
///
/// - Directory mode: `"List Cordis Inspect Providers"`
/// - Query mode: `"Query Cordis {platform} {provider}.{method}"`
pub fn present_inspect_call(args: &CordisInspectArgs) -> String {
    match args {
        CordisInspectArgs::Directory => "List Cordis Inspect Providers".to_owned(),
        CordisInspectArgs::Query(q) => {
            format!(
                "Query Cordis {} {}.{}",
                q.platform.as_str(),
                q.provider,
                q.method
            )
        }
    }
}

/// Render the full replay-safe `GenericCallView` for a `cordis_inspect` call
/// (`tool-cordis/src/present.ts:9-13`).
pub fn present_inspect_call_view(args: &CordisInspectArgs) -> CordisInspectCallView {
    CordisInspectCallView {
        card: "generic",
        kind: "read",
        title: present_inspect_call(args),
    }
}
