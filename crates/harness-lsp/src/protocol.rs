//! LSP wire protocol capability shapes and local-server bound validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/protocol.ts:1-75`
//!     (`WireTextDocumentSyncKind`, `WireTextDocumentSyncOptions`, `WireProviderCapability`,
//!     `WireServerCapabilities`)
//!   - `upstream/dsh/packages/lsp/lsp-stdio/src/index.ts:32-36,199-222`
//!     (`DEFAULT_MAX_MESSAGE_BYTES`, `DEFAULT_MAX_STDERR_BYTES`, `DEFAULT_MAX_DOCUMENT_BYTES`,
//!     `DEFAULT_SHUTDOWN_TIMEOUT_MS`, `DEFAULT_KILL_GRACE_MS`, `validateServerConfig`)
//!   - `upstream/dsh/packages/util/timeout/src/index.ts:25` (`MAX_TIMER_DELAY_MS`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making invalid capability states
//!     unrepresentable)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded config validation fail-closed at load)

use crate::error::{LspError, LspErrorCode};
use crate::framing::{DEFAULT_MAX_MESSAGE_BYTES, MAX_ALLOWED_MESSAGE_BYTES};

/// Default stderr tail cap in bytes (`lsp-stdio/src/index.ts:33`).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 1_000_000;

/// Default maximum source document size in bytes (`lsp-stdio/src/index.ts:34`).
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 4_000_000;

/// Default graceful `shutdown`/`exit` timeout budget in ms (`lsp-stdio/src/index.ts:35`).
pub const DEFAULT_SHUTDOWN_TIMEOUT_MS: u64 = 5_000;

/// Default cancel and SIGTERM->SIGKILL grace window in ms (`lsp-stdio/src/index.ts:36`).
pub const DEFAULT_KILL_GRACE_MS: u64 = 2_000;

/// Maximum positive timer delay accepted across DSH plugins (`util/timeout/src/index.ts:25`).
pub const MAX_TIMER_DELAY_MS: u64 = 2_147_483_647;

/// Hard upper bound for `max_stderr_bytes` and `max_document_bytes` config validation (DoS cap).
pub const MAX_ALLOWED_LOCAL_BYTES: usize = 64_000_000;

/// Legacy enum form of `textDocumentSync` (`protocol.ts:53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireTextDocumentSyncKind {
    /// `0` — server does not support document sync.
    None = 0,
    /// `1` — full document sync (implies `didOpen`/`didClose`).
    Full = 1,
    /// `2` — incremental document sync (implies `didOpen`/`didClose`).
    Incremental = 2,
}

impl WireTextDocumentSyncKind {
    /// Parse wire integer `0 | 1 | 2`.
    pub const fn from_wire(raw: i64) -> Option<Self> {
        match raw {
            0 => Some(Self::None),
            1 => Some(Self::Full),
            2 => Some(Self::Incremental),
            _ => None,
        }
    }
}

/// Options-object form of `textDocumentSync` (`protocol.ts:56-59`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WireTextDocumentSyncOptions {
    /// Explicit `openClose` boolean (`true` required for transient open/close).
    pub open_close: Option<bool>,
    /// Optional change sync kind.
    pub change: Option<WireTextDocumentSyncKind>,
}

/// Server `textDocumentSync` capability in either enum or options form (`protocol.ts:67`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireTextDocumentSync {
    /// Legacy numeric enum (`0 | 1 | 2`).
    Kind(WireTextDocumentSyncKind),
    /// Options object (`{ openClose?, change? }`).
    Options(WireTextDocumentSyncOptions),
}

/// One `ServerCapabilities.*Provider` slot (`protocol.ts:62`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum WireProviderCapability {
    /// Field absent or `null`.
    #[default]
    Absent,
    /// Explicit boolean (`true` = supported, `false` = unsupported).
    Bool(bool),
    /// Registration options object (always means supported).
    Options,
}

impl WireProviderCapability {
    /// Whether this capability slot advertises support (`translate.ts:53-57`).
    pub const fn is_supported(self) -> bool {
        match self {
            Self::Absent => false,
            Self::Bool(b) => b,
            Self::Options => true,
        }
    }
}

/// Subset of LSP `ServerCapabilities` inspected by the stdio host (`protocol.ts:65-72`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireServerCapabilities {
    /// Negotiated `positionEncoding`, if advertised.
    pub position_encoding: Option<String>,
    /// Document synchronization capability.
    pub text_document_sync: Option<WireTextDocumentSync>,
    /// `definitionProvider` slot.
    pub definition_provider: WireProviderCapability,
    /// `referencesProvider` slot.
    pub references_provider: WireProviderCapability,
    /// `implementationProvider` slot.
    pub implementation_provider: WireProviderCapability,
    /// `hoverProvider` slot.
    pub hover_provider: WireProviderCapability,
}

/// Validated byte and timer bounds for one `lsp-stdio` server configuration
/// (`lsp-stdio/src/index.ts:32-36,199-222`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspLocalServerLimits {
    /// Largest single framed message accepted from the server (bytes).
    pub max_message_bytes: usize,
    /// Largest stderr tail retained for diagnostics (bytes).
    pub max_stderr_bytes: usize,
    /// Largest source document opened by the host (bytes).
    pub max_document_bytes: usize,
    /// Graceful `shutdown`/`exit` timeout budget (ms).
    pub shutdown_timeout_ms: u64,
    /// Request-cancel and SIGTERM->SIGKILL grace (ms).
    pub kill_grace_ms: u64,
}

impl Default for LspLocalServerLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_MESSAGE_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            shutdown_timeout_ms: DEFAULT_SHUTDOWN_TIMEOUT_MS,
            kill_grace_ms: DEFAULT_KILL_GRACE_MS,
        }
    }
}

impl LspLocalServerLimits {
    /// Validate all timer and byte limits fail-closed (`lsp-stdio/src/index.ts:199-222`).
    pub fn validate(&self) -> Result<(), LspError> {
        let location = "harness-lsp::protocol::LspLocalServerLimits::validate (upstream: lsp-stdio/src/index.ts:199-222)";
        validate_timer("shutdown_timeout_ms", self.shutdown_timeout_ms, location)?;
        validate_timer("kill_grace_ms", self.kill_grace_ms, location)?;
        validate_byte_cap(
            "max_stderr_bytes",
            self.max_stderr_bytes,
            MAX_ALLOWED_LOCAL_BYTES,
            location,
        )?;
        validate_byte_cap(
            "max_message_bytes",
            self.max_message_bytes,
            MAX_ALLOWED_MESSAGE_BYTES,
            location,
        )?;
        validate_byte_cap(
            "max_document_bytes",
            self.max_document_bytes,
            MAX_ALLOWED_LOCAL_BYTES,
            location,
        )?;
        Ok(())
    }
}

fn validate_timer(name: &str, value: u64, location: &'static str) -> Result<(), LspError> {
    if value == 0 || value > MAX_TIMER_DELAY_MS {
        return Err(LspError::new(
            LspErrorCode::LspInvalidConfig,
            format!("lsp-stdio: {name} must be a positive integer no greater than {MAX_TIMER_DELAY_MS}"),
            format!("1..={MAX_TIMER_DELAY_MS} ms"),
            format!("{value} ms"),
            location,
            "configure a positive timer delay within MAX_TIMER_DELAY_MS",
        ));
    }
    Ok(())
}

fn validate_byte_cap(
    name: &str,
    value: usize,
    max: usize,
    location: &'static str,
) -> Result<(), LspError> {
    if value == 0 || value > max {
        return Err(LspError::new(
            LspErrorCode::LspInvalidConfig,
            format!("lsp-stdio: {name} must be a positive integer within 1..={max}"),
            format!("1..={max} bytes"),
            format!("{value} bytes"),
            location,
            "configure a positive byte cap within allowed bounds",
        ));
    }
    Ok(())
}
