//! Pure LSP protocol translation functions: operation->method mapping, server capability checks,
//! position-encoding negotiation, `Location`/`LocationLink`/`Hover` normalization, and pure
//! request/server-request helpers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/translate.ts:1-257`
//!     (`requestMethod`, `supportsOperation`, `supportsTransientOpen`,
//!     `negotiatePositionEncoding`, `initializeCapabilities`, `normalizeLocations`,
//!     `normalizeHover`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/instance.ts:116-124,183-196,238-263,331-349`
//!     (`initialize` params, `CLIENT_CAPABILITIES`, `sendRequest` params, `normalize`,
//!     `answerServerRequest`, `LIFECYCLE_NOOP_METHODS`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/tests/translate.spec.ts:1-177`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (exhaustive match over closed `LspOperation` and
//!     `ServerRequestAction` enums)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps on locations count,
//!     hover parts, hover bytes, and URI bytes; zero panics on untrusted payloads)
//!   - `AGENTS.md` §6 (never echo raw URIs, hover markdown, or untrusted server payloads in errors)

use std::collections::BTreeMap;

use crate::error::{LspError, LspErrorCode};
use crate::json::LspJson;
use crate::protocol::{
    WireProviderCapability, WireServerCapabilities, WireTextDocumentSync,
    WireTextDocumentSyncKind, WireTextDocumentSyncOptions,
};
use crate::seam::{
    LspHover, LspLocation, LspOperation, LspPosition, LspQueryResult, LspRange, MAX_URI_BYTES,
};

/// Maximum number of locations accepted in a single normalized navigation response (DoS cap).
pub const MAX_LOCATIONS_PER_RESULT: usize = 100_000;

/// Maximum number of `MarkedString` entries accepted in a single `Hover.contents` array (DoS cap).
pub const MAX_HOVER_PARTS: usize = 1_024;

/// Maximum combined byte length of normalized hover text (DoS cap).
pub const MAX_HOVER_CONTENTS_BYTES: usize = 16_000_000;

/// Server->client lifecycle request methods acknowledged with a `null` result
/// (`lsp-stdio/src/instance.ts:331-335`).
pub const LIFECYCLE_NOOP_METHODS: [&str; 3] = [
    "window/workDoneProgress/create",
    "client/registerCapability",
    "client/unregisterCapability",
];

/// Map a closed [`LspOperation`] to its LSP `textDocument/*` request method (`translate.ts:31-40`).
pub const fn request_method(operation: LspOperation) -> &'static str {
    match operation {
        LspOperation::GoToDefinition => "textDocument/definition",
        LspOperation::FindReferences => "textDocument/references",
        LspOperation::GoToImplementation => "textDocument/implementation",
        LspOperation::Hover => "textDocument/hover",
    }
}

/// Whether the server's `initialize` capabilities advertise support for `operation`
/// (`translate.ts:43-66`).
pub const fn supports_operation(
    capabilities: &WireServerCapabilities,
    operation: LspOperation,
) -> bool {
    let slot = match operation {
        LspOperation::GoToDefinition => capabilities.definition_provider,
        LspOperation::FindReferences => capabilities.references_provider,
        LspOperation::GoToImplementation => capabilities.implementation_provider,
        LspOperation::Hover => capabilities.hover_provider,
    };
    slot.is_supported()
}

/// Whether `textDocumentSync` permits the transient `didOpen`/`didClose` lifecycle
/// (`translate.ts:75-84`).
///
/// Legacy enum `Full` (1) and `Incremental` (2) imply open/close; `None` (0) and `None` (absent)
/// do not. Options form requires explicit `open_close == Some(true)` (no `change` fallback).
pub const fn supports_transient_open(sync: Option<&WireTextDocumentSync>) -> bool {
    match sync {
        None => false,
        Some(WireTextDocumentSync::Kind(kind)) => matches!(
            kind,
            WireTextDocumentSyncKind::Full | WireTextDocumentSyncKind::Incremental
        ),
        Some(WireTextDocumentSync::Options(opts)) => matches!(opts.open_close, Some(true)),
    }
}

/// Validate the negotiated position encoding (`translate.ts:92-99`).
///
/// An omitted encoding defaults to `"utf-16"`; any other value fails closed with
/// `LSP_UNSUPPORTED_ENCODING`.
pub fn negotiate_position_encoding(encoding: Option<&str>) -> Result<&'static str, LspError> {
    let location = "harness-lsp::translate::negotiate_position_encoding (upstream: lsp-stdio/src/translate.ts:92-99)";
    match encoding {
        None | Some("utf-16") => Ok("utf-16"),
        Some(other) => Err(LspError::new(
            LspErrorCode::LspUnsupportedEncoding,
            "server negotiated unsupported position encoding; this host requires utf-16",
            "\"utf-16\" or omitted",
            format!("unsupported encoding ({} bytes)", other.len()),
            location,
            "configure the language server to negotiate utf-16 position encoding",
        )),
    }
}

/// Extract [`WireServerCapabilities`] from an untrusted `initialize` response result
/// (`translate.ts:107-116`).
pub fn initialize_capabilities(result: &LspJson) -> Result<WireServerCapabilities, LspError> {
    let location = "harness-lsp::translate::initialize_capabilities (upstream: lsp-stdio/src/translate.ts:107-116)";
    let Some(root) = result.as_object() else {
        return Err(malformed_response(
            "LSP initialize result was not an object",
            "JSON object",
            result.kind_name(),
            location,
        ));
    };
    let Some(caps_val) = root.get("capabilities") else {
        return Err(malformed_response(
            "LSP initialize result had no capabilities object",
            "capabilities JSON object",
            "missing capabilities",
            location,
        ));
    };
    let Some(caps) = caps_val.as_object() else {
        return Err(malformed_response(
            "LSP initialize result had no capabilities object",
            "capabilities JSON object",
            caps_val.kind_name(),
            location,
        ));
    };

    let position_encoding = caps
        .get("positionEncoding")
        .and_then(LspJson::as_str)
        .map(str::to_owned);

    let text_document_sync = caps
        .get("textDocumentSync")
        .and_then(parse_text_document_sync);

    Ok(WireServerCapabilities {
        position_encoding,
        text_document_sync,
        definition_provider: parse_provider_capability(caps.get("definitionProvider")),
        references_provider: parse_provider_capability(caps.get("referencesProvider")),
        implementation_provider: parse_provider_capability(caps.get("implementationProvider")),
        hover_provider: parse_provider_capability(caps.get("hoverProvider")),
    })
}

fn parse_provider_capability(value: Option<&LspJson>) -> WireProviderCapability {
    match value {
        None | Some(LspJson::Null) => WireProviderCapability::Absent,
        Some(LspJson::Bool(b)) => WireProviderCapability::Bool(*b),
        Some(LspJson::Object(_)) => WireProviderCapability::Options,
        Some(_) => WireProviderCapability::Absent,
    }
}

fn parse_text_document_sync(value: &LspJson) -> Option<WireTextDocumentSync> {
    match value {
        LspJson::Int(n) => WireTextDocumentSyncKind::from_wire(*n).map(WireTextDocumentSync::Kind),
        LspJson::Object(obj) => {
            let open_close = obj.get("openClose").and_then(LspJson::as_bool);
            let change = obj
                .get("change")
                .and_then(LspJson::as_i64)
                .and_then(WireTextDocumentSyncKind::from_wire);
            Some(WireTextDocumentSync::Options(WireTextDocumentSyncOptions {
                open_close,
                change,
            }))
        }
        _ => None,
    }
}

/// Normalize a navigation result (`Location`, `Location[]`, `LocationLink[]`, or `null`) into
/// [`LspLocation`] entries (`translate.ts:165-186`).
///
/// Missing results (`None`) are rejected with `LSP_MALFORMED_RESPONSE` (`translate.ts:167`).
pub fn normalize_locations(payload: Option<&LspJson>) -> Result<Vec<LspLocation>, LspError> {
    let location =
        "harness-lsp::translate::normalize_locations (upstream: lsp-stdio/src/translate.ts:165-186)";
    let Some(value) = payload else {
        return Err(malformed_response(
            "LSP navigation result was missing",
            "Location, Location[], LocationLink[], or null",
            "missing result",
            location,
        ));
    };
    if matches!(value, LspJson::Null) {
        return Ok(Vec::new());
    }

    let slice: &[LspJson] = match value {
        LspJson::Array(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };
    if slice.len() > MAX_LOCATIONS_PER_RESULT {
        return Err(malformed_response(
            "LSP navigation result exceeded MAX_LOCATIONS_PER_RESULT",
            "<= MAX_LOCATIONS_PER_RESULT locations",
            "location list cap exceeded",
            location,
        ));
    }

    let mut out = Vec::with_capacity(slice.len());
    for element in slice {
        let Some(record) = element.as_object() else {
            return Err(malformed_response(
                "LSP navigation result contained a non-object entry",
                "Location or LocationLink object",
                element.kind_name(),
                location,
            ));
        };
        if let Some(loc) = parse_location_link(record)? {
            out.push(loc);
        } else if let Some(loc) = parse_location(record)? {
            out.push(loc);
        } else {
            return Err(malformed_response(
                "LSP navigation result contained neither a Location nor a LocationLink",
                "Location { uri, range } or LocationLink { targetUri, targetSelectionRange }",
                "unrecognized object shape",
                location,
            ));
        }
    }
    Ok(out)
}

fn parse_location_link(
    record: &BTreeMap<String, LspJson>,
) -> Result<Option<LspLocation>, LspError> {
    let Some(uri) = record.get("targetUri").and_then(LspJson::as_str) else {
        return Ok(None);
    };
    let Some(range) = record.get("targetSelectionRange").and_then(parse_range) else {
        return Ok(None);
    };
    validate_uri(uri)?;
    Ok(Some(LspLocation {
        uri: uri.to_owned(),
        range,
    }))
}

fn parse_location(record: &BTreeMap<String, LspJson>) -> Result<Option<LspLocation>, LspError> {
    let Some(uri) = record.get("uri").and_then(LspJson::as_str) else {
        return Ok(None);
    };
    let Some(range) = record.get("range").and_then(parse_range) else {
        return Ok(None);
    };
    validate_uri(uri)?;
    Ok(Some(LspLocation {
        uri: uri.to_owned(),
        range,
    }))
}

fn validate_uri(uri: &str) -> Result<(), LspError> {
    let location =
        "harness-lsp::translate::validate_uri (upstream: lsp-stdio/src/translate.ts:175-182)";
    if uri.len() > MAX_URI_BYTES || uri.contains('\0') {
        return Err(LspError::new(
            LspErrorCode::LspMalformedResponse,
            "LSP location URI violated length or NUL bounds",
            format!("URI without NUL (<= {MAX_URI_BYTES} bytes)"),
            format!("{} bytes", uri.len()),
            location,
            "return bounded valid URIs from the language server",
        ));
    }
    Ok(())
}

fn parse_range(value: &LspJson) -> Option<LspRange> {
    let obj = value.as_object()?;
    let start = parse_position(obj.get("start")?)?;
    let end = parse_position(obj.get("end")?)?;
    Some(LspRange { start, end })
}

fn parse_position(value: &LspJson) -> Option<LspPosition> {
    let obj = value.as_object()?;
    let line = parse_coordinate(obj.get("line")?)?;
    let character = parse_coordinate(obj.get("character")?)?;
    Some(LspPosition { line, character })
}

/// Nonnegative wire integer coordinate (`translate.ts:154-156`).
fn parse_coordinate(value: &LspJson) -> Option<u64> {
    match value {
        LspJson::Int(n) if *n >= 0 => u64::try_from(*n).ok(),
        _ => None,
    }
}

/// Normalize a `Hover` payload (`Hover` or `null`) into [`Option<LspHover>`]
/// (`translate.ts:203-213`).
///
/// Missing results (`None`) are rejected with `LSP_MALFORMED_RESPONSE` (`translate.ts:205`).
pub fn normalize_hover(payload: Option<&LspJson>) -> Result<Option<LspHover>, LspError> {
    let location =
        "harness-lsp::translate::normalize_hover (upstream: lsp-stdio/src/translate.ts:203-213)";
    let Some(value) = payload else {
        return Err(malformed_response(
            "LSP hover result was missing",
            "Hover object or null",
            "missing result",
            location,
        ));
    };
    if matches!(value, LspJson::Null) {
        return Ok(None);
    }
    let Some(obj) = value.as_object() else {
        return Err(malformed_response(
            "LSP hover result was not an object",
            "Hover object or null",
            value.kind_name(),
            location,
        ));
    };
    let contents = render_hover_contents(obj.get("contents"))?;
    if contents.is_empty() {
        return Ok(None);
    }
    let range = match obj.get("range") {
        None => None,
        Some(raw_range) => match parse_range(raw_range) {
            Some(r) => Some(r),
            None => {
                return Err(malformed_response(
                    "LSP hover result contained a malformed range",
                    "valid Range object",
                    raw_range.kind_name(),
                    location,
                ));
            }
        },
    };
    Ok(Some(LspHover { contents, range }))
}

fn render_hover_contents(contents: Option<&LspJson>) -> Result<String, LspError> {
    let location = "harness-lsp::translate::render_hover_contents (upstream: lsp-stdio/src/translate.ts:216-241)";
    let Some(value) = contents else {
        return Err(malformed_response(
            "LSP hover result had no contents",
            "MarkupContent, MarkedString, or MarkedString[]",
            "missing contents",
            location,
        ));
    };
    if matches!(value, LspJson::Null) {
        return Err(malformed_response(
            "LSP hover result had no contents",
            "MarkupContent, MarkedString, or MarkedString[]",
            "null contents",
            location,
        ));
    }

    match value {
        LspJson::String(s) => {
            check_hover_bytes(s.len(), location)?;
            Ok(s.clone())
        }
        LspJson::Array(items) => {
            if items.len() > MAX_HOVER_PARTS {
                return Err(malformed_response(
                    "LSP hover contents array exceeded MAX_HOVER_PARTS",
                    "<= MAX_HOVER_PARTS MarkedString items",
                    "hover array cap exceeded",
                    location,
                ));
            }
            let mut out = String::new();
            for (idx, item) in items.iter().enumerate() {
                let rendered = render_marked_string_json(item, location)?;
                if idx > 0 {
                    append_hover_checked(&mut out, "\n\n", location)?;
                }
                append_hover_checked(&mut out, &rendered, location)?;
            }
            Ok(out)
        }
        LspJson::Object(record) => {
            if let Some(kind) = record.get("kind").and_then(LspJson::as_str) {
                if kind == "markdown" || kind == "plaintext" {
                    let Some(val) = record.get("value").and_then(LspJson::as_str) else {
                        return Err(malformed_response(
                            "LSP hover MarkupContent value was not a string",
                            "string MarkupContent.value",
                            "non-string or missing value",
                            location,
                        ));
                    };
                    check_hover_bytes(val.len(), location)?;
                    return Ok(val.to_owned());
                }
            }
            if let (Some(lang), Some(val)) = (
                record.get("language").and_then(LspJson::as_str),
                record.get("value").and_then(LspJson::as_str),
            ) {
                return format_fenced_marked_string(lang, val, location);
            }
            Err(malformed_response(
                "LSP hover contents were not MarkupContent, MarkedString, or an array",
                "MarkupContent, MarkedString, or MarkedString[]",
                "unrecognized object shape",
                location,
            ))
        }
        other => Err(malformed_response(
            "LSP hover contents were not MarkupContent, MarkedString, or an array",
            "MarkupContent, MarkedString, or MarkedString[]",
            other.kind_name(),
            location,
        )),
    }
}

fn render_marked_string_json(value: &LspJson, location: &'static str) -> Result<String, LspError> {
    match value {
        LspJson::String(s) => {
            check_hover_bytes(s.len(), location)?;
            Ok(s.clone())
        }
        LspJson::Object(record) => {
            let Some(lang) = record.get("language").and_then(LspJson::as_str) else {
                return Err(malformed_response(
                    "LSP hover contents contained a malformed MarkedString",
                    "string or { language: string, value: string }",
                    "missing or non-string language",
                    location,
                ));
            };
            let Some(val) = record.get("value").and_then(LspJson::as_str) else {
                return Err(malformed_response(
                    "LSP hover contents contained a malformed MarkedString",
                    "string or { language: string, value: string }",
                    "missing or non-string value",
                    location,
                ));
            };
            format_fenced_marked_string(lang, val, location)
        }
        other => Err(malformed_response(
            "LSP hover contents contained a malformed MarkedString",
            "string or { language: string, value: string }",
            other.kind_name(),
            location,
        )),
    }
}

fn format_fenced_marked_string(
    language: &str,
    value: &str,
    location: &'static str,
) -> Result<String, LspError> {
    let total = 3usize
        .checked_add(language.len())
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(value.len()))
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| {
            malformed_response(
                "LSP hover MarkedString byte count overflow",
                "<= MAX_HOVER_CONTENTS_BYTES",
                "overflow",
                location,
            )
        })?;
    check_hover_bytes(total, location)?;
    let mut out = String::with_capacity(total);
    out.push_str("```");
    out.push_str(language);
    out.push('\n');
    out.push_str(value);
    out.push_str("\n```");
    Ok(out)
}

fn check_hover_bytes(len: usize, location: &'static str) -> Result<(), LspError> {
    if len > MAX_HOVER_CONTENTS_BYTES {
        return Err(malformed_response(
            "LSP hover contents exceeded MAX_HOVER_CONTENTS_BYTES",
            "<= MAX_HOVER_CONTENTS_BYTES bytes",
            "hover size cap exceeded",
            location,
        ));
    }
    Ok(())
}

fn append_hover_checked(
    out: &mut String,
    piece: &str,
    location: &'static str,
) -> Result<(), LspError> {
    let next = out.len().checked_add(piece.len()).ok_or_else(|| {
        malformed_response(
            "LSP hover contents byte count overflow",
            "<= MAX_HOVER_CONTENTS_BYTES",
            "overflow",
            location,
        )
    })?;
    check_hover_bytes(next, location)?;
    out.push_str(piece);
    Ok(())
}

/// Dispatch result normalization for any closed [`LspOperation`] (`lsp-stdio/src/instance.ts:238-245`).
pub fn normalize_operation_result(
    operation: LspOperation,
    payload: Option<&LspJson>,
    resolved_workspace_uri: &str,
) -> Result<LspQueryResult, LspError> {
    match operation {
        LspOperation::Hover => Ok(LspQueryResult::Hover {
            hover: normalize_hover(payload)?,
        }),
        LspOperation::GoToDefinition
        | LspOperation::FindReferences
        | LspOperation::GoToImplementation => {
            validate_uri(resolved_workspace_uri)?;
            Ok(LspQueryResult::Locations {
                locations: normalize_locations(payload)?,
                resolved_workspace_uri: resolved_workspace_uri.to_owned(),
            })
        }
    }
}

/// Build the pure JSON-RPC `params` object for an LSP operation (`lsp-stdio/src/instance.ts:183-196`).
///
/// `findReferences` always sets `context: { includeDeclaration: true }`.
pub fn build_query_params(
    operation: LspOperation,
    uri: &str,
    position: LspPosition,
) -> Result<LspJson, LspError> {
    let location =
        "harness-lsp::translate::build_query_params (upstream: lsp-stdio/src/instance.ts:183-196)";
    validate_uri(uri)?;
    let line = i64::try_from(position.line).map_err(|_| {
        LspError::new(
            LspErrorCode::InvalidArgs,
            "position.line exceeds i64::MAX",
            "line <= i64::MAX",
            "overflow",
            location,
            "supply a line coordinate within i64::MAX",
        )
    })?;
    let character = i64::try_from(position.character).map_err(|_| {
        LspError::new(
            LspErrorCode::InvalidArgs,
            "position.character exceeds i64::MAX",
            "character <= i64::MAX",
            "overflow",
            location,
            "supply a character coordinate within i64::MAX",
        )
    })?;

    let mut params = BTreeMap::new();
    params.insert(
        "textDocument".to_owned(),
        LspJson::object([("uri", LspJson::String(uri.to_owned()))]),
    );
    params.insert(
        "position".to_owned(),
        LspJson::object([
            ("line", LspJson::Int(line)),
            ("character", LspJson::Int(character)),
        ]),
    );
    if matches!(operation, LspOperation::FindReferences) {
        params.insert(
            "context".to_owned(),
            LspJson::object([("includeDeclaration", LspJson::Bool(true))]),
        );
    }
    Ok(LspJson::Object(params))
}

/// Build the pure `initialize` request `params` advertising UTF-16 positions, workspace folders,
/// configuration, markdown/plaintext hover, and link support (`lsp-stdio/src/instance.ts:116-124,340-349`).
pub fn build_initialize_params(
    workspace_uri: &str,
    initialization_options: LspJson,
) -> Result<LspJson, LspError> {
    validate_uri(workspace_uri)?;
    let client_capabilities = LspJson::object([
        (
            "general",
            LspJson::object([(
                "positionEncodings",
                LspJson::Array(vec![LspJson::String("utf-16".to_owned())]),
            )]),
        ),
        (
            "workspace",
            LspJson::object([
                ("workspaceFolders", LspJson::Bool(true)),
                ("configuration", LspJson::Bool(true)),
            ]),
        ),
        (
            "textDocument",
            LspJson::object([
                (
                    "synchronization",
                    LspJson::object([("dynamicRegistration", LspJson::Bool(false))]),
                ),
                (
                    "hover",
                    LspJson::object([(
                        "contentFormat",
                        LspJson::Array(vec![
                            LspJson::String("markdown".to_owned()),
                            LspJson::String("plaintext".to_owned()),
                        ]),
                    )]),
                ),
                (
                    "definition",
                    LspJson::object([("linkSupport", LspJson::Bool(true))]),
                ),
                (
                    "implementation",
                    LspJson::object([("linkSupport", LspJson::Bool(true))]),
                ),
                ("references", LspJson::Object(BTreeMap::new())),
            ]),
        ),
    ]);

    Ok(LspJson::object([
        ("processId", LspJson::Null),
        ("rootUri", LspJson::String(workspace_uri.to_owned())),
        (
            "workspaceFolders",
            LspJson::Array(vec![LspJson::object([
                ("uri", LspJson::String(workspace_uri.to_owned())),
                ("name", LspJson::String("workspace".to_owned())),
            ])]),
        ),
        ("capabilities", client_capabilities),
        ("initializationOptions", initialization_options),
    ]))
}

/// Pure policy classification for server->client JSON-RPC requests (`lsp-stdio/src/instance.ts:247-263`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerRequestAction {
    /// Answer `workspace/configuration` with `item_count` copies of static configuration.
    AnswerConfiguration {
        /// Number of requested configuration items.
        item_count: usize,
    },
    /// Acknowledge lifecycle bookkeeping request with `null` result.
    AcknowledgeNoop,
    /// Refuse `workspace/applyEdit` (this host never mutates workspace files).
    RejectApplyEdit,
    /// Refuse any other unsupported server->client request.
    RejectUnsupported,
}

/// Classify a server->client JSON-RPC request method according to `LspInstance::answerServerRequest`
/// (`lsp-stdio/src/instance.ts:247-263,331-335`).
pub fn classify_server_request(method: &str, params: Option<&LspJson>) -> ServerRequestAction {
    if method == "workspace/configuration" {
        let item_count = params
            .and_then(LspJson::as_object)
            .and_then(|obj| obj.get("items"))
            .and_then(LspJson::as_array)
            .map_or(0, |items| items.len());
        return ServerRequestAction::AnswerConfiguration { item_count };
    }
    if LIFECYCLE_NOOP_METHODS.contains(&method) {
        return ServerRequestAction::AcknowledgeNoop;
    }
    if method == "workspace/applyEdit" {
        return ServerRequestAction::RejectApplyEdit;
    }
    ServerRequestAction::RejectUnsupported
}

fn malformed_response(
    message: &str,
    expected: &str,
    found: &str,
    location: &'static str,
) -> LspError {
    LspError::new(
        LspErrorCode::LspMalformedResponse,
        message,
        expected,
        found,
        location,
        "ensure the language server returns spec-compliant LSP JSON payloads",
    )
}
