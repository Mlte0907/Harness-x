//! LSP seam vocabulary, atomic extension-based provider registry, and normalized query/result
//! contracts.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp/src/brand.ts:1-21` (`LspProviderId`)
//!   - `upstream/dsh/packages/lsp/lsp/src/types.ts:1-130` (`LspOperation`, `LspPosition`,
//!     `LspRange`, `LspQueryRequest`, `LspProviderQuery`, `LspLocation`, `LspHover`,
//!     `LspQueryResult`)
//!   - `upstream/dsh/packages/lsp/lsp/src/index.ts:61-163` (`finalExtension`, `EXTENSION_PATTERN`,
//!     `normalizeExtension`, atomic `registerProvider`, order-independent `query` routing)
//!   - `upstream/dsh/packages/lsp/lsp/tests/lsp.spec.ts:1-188`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `LspOperation`, `LspQueryResult`)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `LspRegistrationToken` for
//!     explicit, generation-checked release)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, DoS caps on providers,
//!     extensions, paths, and URIs; zero panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts paths, URIs, hover text, and provider IDs)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;

use crate::error::{LspError, LspErrorCode};

/// Closed list of the four read-only LSP operations (`lsp/src/types.ts:15`,
/// `tool-lsp/src/render.ts:16`).
pub const LSP_OPERATIONS: [LspOperation; 4] = [
    LspOperation::GoToDefinition,
    LspOperation::FindReferences,
    LspOperation::GoToImplementation,
    LspOperation::Hover,
];

/// Maximum number of providers concurrently registered in an [`LspProviderRegistry`] (DoS cap).
pub const MAX_PROVIDERS: usize = 256;

/// Maximum number of extensions a single provider may register (DoS cap).
pub const MAX_EXTENSIONS_PER_PROVIDER: usize = 256;

/// Maximum byte length of a provider identifier (DoS cap).
pub const MAX_PROVIDER_ID_BYTES: usize = 128;

/// Maximum byte length of a normalized file extension (DoS cap).
pub const MAX_EXTENSION_BYTES: usize = 64;

/// Maximum byte length of an LSP language identifier (DoS cap).
pub const MAX_LANGUAGE_ID_BYTES: usize = 128;

/// Maximum byte length of a file path or workspace root accepted by pure seam helpers (DoS cap).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Maximum byte length of a document or workspace URI (DoS cap).
pub const MAX_URI_BYTES: usize = 8_192;

/// Opaque branded provider identity (`lsp/src/brand.ts:11-21`).
///
/// Manual `Debug` redacts the inner string to its byte length.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LspProviderId(String);

impl LspProviderId {
    /// Brand a string as an [`LspProviderId`] without validation (validation occurs at
    /// registration, matching `lsp/src/brand.ts:14-21`).
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Borrow the underlying identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume and return the underlying string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for LspProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LspProviderId(<{} bytes>)", self.0.len())
    }
}

/// The four closed read-only semantic LSP queries (`lsp/src/types.ts:15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LspOperation {
    /// `textDocument/definition`.
    GoToDefinition,
    /// `textDocument/references` (always includes declaration).
    FindReferences,
    /// `textDocument/implementation`.
    GoToImplementation,
    /// `textDocument/hover`.
    Hover,
}

impl LspOperation {
    /// Wire operation name matching `lsp/src/types.ts:15`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GoToDefinition => "goToDefinition",
            Self::FindReferences => "findReferences",
            Self::GoToImplementation => "goToImplementation",
            Self::Hover => "hover",
        }
    }

    /// Parse a wire operation string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "goToDefinition" => Some(Self::GoToDefinition),
            "findReferences" => Some(Self::FindReferences),
            "goToImplementation" => Some(Self::GoToImplementation),
            "hover" => Some(Self::Hover),
            _ => None,
        }
    }
}

impl fmt::Display for LspOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A zero-based UTF-16 cursor coordinate, matching the LSP wire convention (`lsp/src/types.ts:18-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LspPosition {
    /// Zero-based line.
    pub line: u64,
    /// Zero-based UTF-16 code-unit offset within the line.
    pub character: u64,
}

/// A zero-based UTF-16 half-open range `[start, end)` (`lsp/src/types.ts:26-29`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LspRange {
    /// Inclusive start coordinate.
    pub start: LspPosition,
    /// Exclusive end coordinate.
    pub end: LspPosition,
}

/// Caller's normalized LSP query (`lsp/src/types.ts:36-45`).
///
/// Manual `Debug` redacts `file_path` and `workspace_root`.
#[derive(Clone, PartialEq, Eq)]
pub struct LspQueryRequest {
    /// Which semantic query to run.
    pub operation: LspOperation,
    /// Source file path (relative to `workspace_root` or absolute).
    pub file_path: String,
    /// Zero-based UTF-16 cursor position.
    pub position: LspPosition,
    /// Caller-supplied workspace root.
    pub workspace_root: String,
}

impl fmt::Debug for LspQueryRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspQueryRequest")
            .field("operation", &self.operation)
            .field("file_path_bytes", &self.file_path.len())
            .field("position", &self.position)
            .field("workspace_root_bytes", &self.workspace_root.len())
            .finish()
    }
}

/// Provider-facing query enriched with the `language_id` derived from the seam's extension table
/// (`lsp/src/types.ts:52-55`).
///
/// Manual `Debug` redacts `file_path` and `workspace_root`.
#[derive(Clone, PartialEq, Eq)]
pub struct LspProviderQuery {
    /// Which semantic query to run.
    pub operation: LspOperation,
    /// Source file path.
    pub file_path: String,
    /// Zero-based UTF-16 cursor position.
    pub position: LspPosition,
    /// Caller-supplied workspace root.
    pub workspace_root: String,
    /// LSP language id from the provider's extension mapping.
    pub language_id: String,
}

impl fmt::Debug for LspProviderQuery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspProviderQuery")
            .field("operation", &self.operation)
            .field("file_path_bytes", &self.file_path.len())
            .field("position", &self.position)
            .field("workspace_root_bytes", &self.workspace_root.len())
            .field("language_id", &self.language_id)
            .finish()
    }
}

/// One resolved location: a document URI and range (`lsp/src/types.ts:58-63`).
///
/// Manual `Debug` redacts `uri`.
#[derive(Clone, PartialEq, Eq)]
pub struct LspLocation {
    /// Target document URI (`file:` or otherwise), verbatim from the server.
    pub uri: String,
    /// Range within the target document.
    pub range: LspRange,
}

impl fmt::Debug for LspLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspLocation")
            .field("uri_bytes", &self.uri.len())
            .field("range", &self.range)
            .finish()
    }
}

/// Normalized hover content (`lsp/src/types.ts:66-71`).
///
/// Manual `Debug` redacts `contents`.
#[derive(Clone, PartialEq, Eq)]
pub struct LspHover {
    /// Normalized hover text (markdown or plaintext).
    pub contents: String,
    /// Optional range the hover applies to.
    pub range: Option<LspRange>,
}

impl fmt::Debug for LspHover {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspHover")
            .field("contents_bytes", &self.contents.len())
            .field("range", &self.range)
            .finish()
    }
}

/// Closed normalized LSP query result union (`lsp/src/types.ts:83-85`).
///
/// Manual `Debug` redacts URIs and hover contents.
#[derive(Clone, PartialEq, Eq)]
pub enum LspQueryResult {
    /// Navigation result (`goToDefinition`, `findReferences`, `goToImplementation`).
    Locations {
        /// Normalized locations (empty for no results).
        locations: Vec<LspLocation>,
        /// Provider's canonical `file:` URI for the workspace root.
        resolved_workspace_uri: String,
    },
    /// Hover result (`hover`).
    Hover {
        /// Normalized hover content, or `None` when there is no hover at the position.
        hover: Option<LspHover>,
    },
}

impl fmt::Debug for LspQueryResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locations {
                locations,
                resolved_workspace_uri,
            } => f
                .debug_struct("LspQueryResult::Locations")
                .field("locations_len", &locations.len())
                .field("resolved_workspace_uri_bytes", &resolved_workspace_uri.len())
                .finish(),
            Self::Hover { hover } => f
                .debug_struct("LspQueryResult::Hover")
                .field("hover", hover)
                .finish(),
        }
    }
}

/// Extract a file's final extension as a normalized lowercase leading-dot key (`Foo.TS` -> `.ts`,
/// `foo.d.ts` -> `.ts`). Returns `""` for no extension or a leading-dot dotfile (`.bashrc`).
/// Splits on both `/` and `\` (`lsp/src/index.ts:61-68`).
pub fn final_extension(file_path: &str) -> String {
    let base = match file_path.rfind(['/', '\\']) {
        Some(idx) => &file_path[idx + 1..],
        None => file_path,
    };
    let Some(dot) = base.rfind('.') else {
        return String::new();
    };
    if dot == 0 {
        return String::new();
    }
    base[dot..].to_lowercase()
}

/// Normalize an extension mapping key to lowercase leading-dot form and validate against
/// `EXTENSION_PATTERN = /^\.[^./\\]+$/` (`lsp/src/index.ts:71,111-114,154-160`).
pub fn normalize_extension(raw_ext: &str) -> Result<String, LspError> {
    let location = "harness-lsp::seam::normalize_extension (upstream: lsp/src/index.ts:71,154-160)";
    if raw_ext.len() > MAX_EXTENSION_BYTES {
        return Err(LspError::new(
            LspErrorCode::LspInvalidProvider,
            "LSP provider extension exceeds MAX_EXTENSION_BYTES",
            format!("extension <= {MAX_EXTENSION_BYTES} bytes"),
            format!("{} bytes", raw_ext.len()),
            location,
            "use a concise leading-dot extension such as \".ts\"",
        ));
    }
    let lower = raw_ext.to_lowercase();
    let normalized = if lower.starts_with('.') {
        lower
    } else {
        let mut s = String::with_capacity(lower.len().saturating_add(1));
        s.push('.');
        s.push_str(&lower);
        s
    };
    if normalized.len() > MAX_EXTENSION_BYTES {
        return Err(LspError::new(
            LspErrorCode::LspInvalidProvider,
            "normalized LSP provider extension exceeds MAX_EXTENSION_BYTES",
            format!("extension <= {MAX_EXTENSION_BYTES} bytes"),
            format!("{} bytes", normalized.len()),
            location,
            "use a concise leading-dot extension such as \".ts\"",
        ));
    }
    let rest = &normalized[1..];
    if rest.is_empty()
        || rest
            .chars()
            .any(|c| c == '.' || c == '/' || c == '\\' || c == '\0' || c.is_ascii_control())
    {
        return Err(LspError::new(
            LspErrorCode::LspInvalidProvider,
            "LSP provider maps an invalid extension",
            "single leading dot followed by non-dot, non-separator, non-control characters",
            format!("invalid extension ({} bytes)", raw_ext.len()),
            location,
            "map final extensions like \".ts\" or \"ts\" without dots or path separators",
        ));
    }
    Ok(normalized)
}

/// Pure registration descriptor for one provider (`lsp/src/types.ts:92-104`).
///
/// Uses a `Vec<(String, String)>` rather than a map so intra-provider case-colliding duplicates
/// (e.g. `".ts"` and `"TS"`) are preserved and rejected fail-closed (`lsp.spec.ts:103`).
#[derive(Clone, PartialEq, Eq)]
pub struct LspProviderRegistration {
    /// Stable provider identity.
    pub id: LspProviderId,
    /// Raw extension -> LSP language id pairs.
    pub extension_to_language: Vec<(String, String)>,
}

impl fmt::Debug for LspProviderRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspProviderRegistration")
            .field("id", &self.id)
            .field("extensions_len", &self.extension_to_language.len())
            .finish()
    }
}

/// Explicit release token returned by [`LspProviderRegistry::register_provider`]
/// (`lsp/src/index.ts:131-141`, `AGENTS.md` §4 Invariant #4).
#[must_use = "keep or pass this token to LspProviderRegistry::unregister to release reservations"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspRegistrationToken {
    provider_id: LspProviderId,
    generation: u64,
}

impl LspRegistrationToken {
    /// Borrow the registered provider identifier.
    pub fn provider_id(&self) -> &LspProviderId {
        &self.provider_id
    }
}

/// Selected route returned by extension lookup (`lsp/src/index.ts:74-77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspRouteSelection {
    /// Selected provider identifier.
    pub provider_id: LspProviderId,
    /// Derived LSP language identifier for the file extension.
    pub language_id: String,
}

#[derive(Clone)]
struct RouteEntry {
    provider_id: LspProviderId,
    language_id: String,
    generation: u64,
}

/// Pure, order-independent, atomic extension -> provider seam registry (`lsp/src/index.ts:83-151`).
#[derive(Default)]
pub struct LspProviderRegistry {
    provider_generations: HashMap<LspProviderId, u64>,
    provider_extensions: HashMap<LspProviderId, Vec<String>>,
    routes: HashMap<String, RouteEntry>,
    next_generation: u64,
}

impl fmt::Debug for LspProviderRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LspProviderRegistry")
            .field("providers_len", &self.provider_generations.len())
            .field("routes_len", &self.routes.len())
            .finish()
    }
}

impl LspProviderRegistry {
    /// Create an empty provider registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of currently registered providers.
    pub fn provider_count(&self) -> usize {
        self.provider_generations.len()
    }

    /// Number of currently reserved extension routes.
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Whether a provider id is currently registered.
    pub fn has_provider(&self, id: &LspProviderId) -> bool {
        self.provider_generations.contains_key(id)
    }

    /// Atomically validate and register a provider and all of its extension routes
    /// (`lsp/src/index.ts:90-141`). Any validation failure or conflict publishes nothing.
    pub fn register_provider(
        &mut self,
        registration: &LspProviderRegistration,
    ) -> Result<LspRegistrationToken, LspError> {
        let location =
            "harness-lsp::seam::LspProviderRegistry::register_provider (upstream: lsp/src/index.ts:90-141)";

        let raw_id = registration.id.as_str();
        if raw_id.trim().is_empty()
            || raw_id.len() > MAX_PROVIDER_ID_BYTES
            || raw_id.bytes().any(|b| b == 0 || b.is_ascii_control())
        {
            return Err(LspError::new(
                LspErrorCode::LspInvalidProvider,
                "an LSP provider id must be a bounded non-empty printable string",
                format!("non-empty id without control chars (<= {MAX_PROVIDER_ID_BYTES} bytes)"),
                format!("{} bytes", raw_id.len()),
                location,
                "supply a valid non-empty provider id",
            ));
        }

        if self.provider_generations.contains_key(&registration.id) {
            return Err(LspError::new(
                LspErrorCode::LspConflict,
                "an LSP provider with this id is already registered",
                "unique provider id",
                format!("duplicate provider id ({} bytes)", raw_id.len()),
                location,
                "unregister the existing provider or use a distinct provider id",
            ));
        }

        let next_providers = self
            .provider_generations
            .len()
            .checked_add(1)
            .ok_or_else(|| {
                LspError::new(
                    LspErrorCode::LspInvalidProvider,
                    "provider count overflow",
                    format!("<= {MAX_PROVIDERS} providers"),
                    "overflow",
                    location,
                    "stay within MAX_PROVIDERS",
                )
            })?;
        if next_providers > MAX_PROVIDERS {
            return Err(LspError::new(
                LspErrorCode::LspInvalidProvider,
                "LSP provider registry reached MAX_PROVIDERS",
                format!("<= {MAX_PROVIDERS} providers"),
                format!("{next_providers} providers"),
                location,
                "unregister unused providers before registering more",
            ));
        }

        if registration.extension_to_language.is_empty() {
            return Err(LspError::new(
                LspErrorCode::LspInvalidProvider,
                "LSP provider registers no file extensions",
                "at least one extension mapping",
                "0 extensions",
                location,
                "map at least one file extension to an LSP language id",
            ));
        }
        if registration.extension_to_language.len() > MAX_EXTENSIONS_PER_PROVIDER {
            return Err(LspError::new(
                LspErrorCode::LspInvalidProvider,
                "LSP provider extension mapping exceeds MAX_EXTENSIONS_PER_PROVIDER",
                format!("1..={MAX_EXTENSIONS_PER_PROVIDER} extensions"),
                format!("{} extensions", registration.extension_to_language.len()),
                location,
                "bound extensions per provider to MAX_EXTENSIONS_PER_PROVIDER",
            ));
        }

        // Validate and normalize all entries before mutating state (all-or-nothing).
        let mut pending: BTreeMap<String, String> = BTreeMap::new();
        for (raw_ext, lang_id) in &registration.extension_to_language {
            let ext = normalize_extension(raw_ext)?;
            if lang_id.trim().is_empty()
                || lang_id.len() > MAX_LANGUAGE_ID_BYTES
                || lang_id.bytes().any(|b| b == 0 || b.is_ascii_control())
            {
                return Err(LspError::new(
                    LspErrorCode::LspInvalidProvider,
                    "LSP provider maps an extension to an invalid or empty language id",
                    format!(
                        "non-empty language id without control chars (<= {MAX_LANGUAGE_ID_BYTES} bytes)"
                    ),
                    format!("{} bytes", lang_id.len()),
                    location,
                    "map each extension to a valid non-empty LSP language id",
                ));
            }
            if pending.contains_key(&ext) {
                return Err(LspError::new(
                    LspErrorCode::LspInvalidProvider,
                    "LSP provider maps the same normalized extension more than once",
                    "unique normalized extensions within one provider",
                    format!("duplicate extension ({} bytes)", ext.len()),
                    location,
                    "remove duplicate case-insensitive extension entries from the provider",
                ));
            }
            pending.insert(ext, lang_id.clone());
        }

        for ext in pending.keys() {
            if self.routes.contains_key(ext) {
                return Err(LspError::new(
                    LspErrorCode::LspConflict,
                    "extension is already handled by another LSP provider",
                    "unclaimed file extension",
                    format!("conflicting extension ({} bytes)", ext.len()),
                    location,
                    "unregister the conflicting provider or remove the overlapping extension",
                ));
            }
        }

        let generation = self.next_generation.checked_add(1).ok_or_else(|| {
            LspError::new(
                LspErrorCode::LspInvalidProvider,
                "registration generation counter overflow",
                "monotonic u64 generation",
                "u64::MAX",
                location,
                "create a fresh LspProviderRegistry",
            )
        })?;
        self.next_generation = generation;

        let owned_exts: Vec<String> = pending.keys().cloned().collect();
        self.provider_generations
            .insert(registration.id.clone(), generation);
        self.provider_extensions
            .insert(registration.id.clone(), owned_exts);
        for (ext, language_id) in pending {
            self.routes.insert(
                ext,
                RouteEntry {
                    provider_id: registration.id.clone(),
                    language_id,
                    generation,
                },
            );
        }

        Ok(LspRegistrationToken {
            provider_id: registration.id.clone(),
            generation,
        })
    }

    /// Release all reservations owned by `token` atomically (`lsp/src/index.ts:135-138`).
    ///
    /// Returns `true` if the token matched the live registration and released it; returns `false`
    /// if the registration was already released or replaced by a later generation.
    pub fn unregister(&mut self, token: LspRegistrationToken) -> bool {
        let Some(&current_gen) = self.provider_generations.get(&token.provider_id) else {
            return false;
        };
        if current_gen != token.generation {
            return false;
        }
        self.provider_generations.remove(&token.provider_id);
        if let Some(exts) = self.provider_extensions.remove(&token.provider_id) {
            for ext in exts {
                if self
                    .routes
                    .get(&ext)
                    .is_some_and(|r| r.generation == token.generation)
                {
                    self.routes.remove(&ext);
                }
            }
        }
        true
    }

    /// Select the provider and language id for `file_path` by final extension
    /// (`lsp/src/index.ts:144-150`).
    pub fn select(&self, file_path: &str) -> Result<LspRouteSelection, LspError> {
        let location =
            "harness-lsp::seam::LspProviderRegistry::select (upstream: lsp/src/index.ts:144-150)";
        if file_path.len() > MAX_PATH_BYTES || file_path.contains('\0') {
            return Err(LspError::new(
                LspErrorCode::InvalidArgs,
                "file_path violated length or NUL bounds",
                format!("path without NUL (<= {MAX_PATH_BYTES} bytes)"),
                format!("{} bytes", file_path.len()),
                location,
                "supply a bounded valid file path",
            ));
        }
        let ext = final_extension(file_path);
        let Some(route) = self.routes.get(&ext) else {
            return Err(LspError::new(
                LspErrorCode::LspUnavailable,
                "no LSP provider handles this file extension",
                "file path with a registered final extension",
                format!("unhandled extension ({} bytes)", ext.len()),
                location,
                "register an LSP provider for this file extension",
            ));
        };
        Ok(LspRouteSelection {
            provider_id: route.provider_id.clone(),
            language_id: route.language_id.clone(),
        })
    }

    /// Resolve a caller [`LspQueryRequest`] into the selected provider id and enriched
    /// [`LspProviderQuery`] (`lsp/src/index.ts:144-150`).
    pub fn resolve_query(
        &self,
        request: &LspQueryRequest,
    ) -> Result<(LspProviderId, LspProviderQuery), LspError> {
        let location = "harness-lsp::seam::LspProviderRegistry::resolve_query (upstream: lsp/src/index.ts:144-150)";
        if request.workspace_root.trim().is_empty()
            || request.workspace_root.len() > MAX_PATH_BYTES
            || request.workspace_root.contains('\0')
        {
            return Err(LspError::new(
                LspErrorCode::LspWorkspaceRequired,
                "LSP query requires a bounded non-empty workspace root",
                format!("non-empty workspace root without NUL (<= {MAX_PATH_BYTES} bytes)"),
                format!("{} bytes", request.workspace_root.len()),
                location,
                "supply the session workspace root",
            ));
        }
        let route = self.select(&request.file_path)?;
        let provider_query = LspProviderQuery {
            operation: request.operation,
            file_path: request.file_path.clone(),
            position: request.position,
            workspace_root: request.workspace_root.clone(),
            language_id: route.language_id,
        };
        Ok((route.provider_id, provider_query))
    }

    /// Return the sorted list of currently claimed normalized extensions (diagnostic helper).
    pub fn registered_extensions(&self) -> Vec<String> {
        let unique: HashSet<&str> = self.routes.keys().map(String::as_str).collect();
        let mut out: Vec<String> = unique.into_iter().map(str::to_owned).collect();
        out.sort();
        out
    }
}
