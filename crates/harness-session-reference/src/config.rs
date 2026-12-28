//! Session-reference configuration defaults, validation, budget calculation, and DoS bounds.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/config.ts:1-21`
//!     (`MAX_REFERENCES`, `DEFAULT_CANDIDATE_LIMIT`, `DEFAULT_MAX_REFERENCE_BYTES`, `Config`)
//!   - `upstream/dsh/packages/context/session-reference/src/index.ts:47,96-135,342-358`
//!     (`DEFAULT_REFERENCE_CONTEXT_FRACTION`, constructor validation, `referenceBudget`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, explicit byte/count/depth DoS
//!     caps, fail-closed float validation)

use crate::error::{SessionReferenceError, SessionReferenceErrorCode};

/// Hard maximum distinct references accepted by one message (`config.ts:4`).
pub const MAX_REFERENCES: usize = 3;

/// Default number of discovery candidates returned to a host (`config.ts:6`).
pub const DEFAULT_CANDIDATE_LIMIT: usize = 50;

/// Minimum automatic UTF-8 budget for one rendered reference JSON object (`config.ts:8`).
pub const DEFAULT_MAX_REFERENCE_BYTES: usize = 65_536;

/// Default fraction of the model context window allocated per source (`index.ts:47`).
pub const DEFAULT_REFERENCE_CONTEXT_FRACTION: f64 = 0.2;

/// Sizing heuristic of UTF-8 bytes per context-window token (`index.ts:357`).
pub const BYTES_PER_TOKEN_HEURISTIC: u64 = 4;

/// Maximum accepted `candidateLimit` value (Bar v2 DoS cap).
pub const MAX_ALLOWED_CANDIDATE_LIMIT: usize = 10_000;

/// Maximum accepted `maxReferenceBytes` value (16 MiB, Bar v2 DoS cap).
pub const MAX_ALLOWED_REFERENCE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum byte length of a single session ID (Bar v2 DoS cap).
pub const MAX_SESSION_ID_BYTES: usize = 4_096;

/// Maximum byte length of a single display/mention label (Bar v2 DoS cap).
pub const MAX_LABEL_BYTES: usize = 4_096;

/// Maximum byte length of a single `dsh-session:` URI (Bar v2 DoS cap).
pub const MAX_URI_BYTES: usize = 16_384;

/// Maximum byte length of a single text block scanned for mentions (4 MiB, Bar v2 DoS cap).
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum mentions extracted from one text block (Bar v2 DoS cap).
pub const MAX_MENTIONS_PER_TEXT: usize = 1_024;

/// Maximum input references inspected by `normalize_references` (Bar v2 DoS cap).
pub const MAX_INPUT_REFERENCES: usize = 1_024;

/// Maximum surface events projected from one snapshot (Bar v2 DoS cap).
pub const MAX_SURFACE_EVENTS: usize = 100_000;

/// Maximum content blocks inspected per message (Bar v2 DoS cap).
pub const MAX_CONTENT_BLOCKS_PER_MESSAGE: usize = 1_024;

/// Maximum candidate records indexed in one discovery call (Bar v2 DoS cap).
pub const MAX_CANDIDATES: usize = 10_000;

/// Maximum byte length of a candidate search query (Bar v2 DoS cap).
pub const MAX_QUERY_BYTES: usize = 1_024;

/// Maximum whitespace-separated search terms per query (Bar v2 DoS cap).
pub const MAX_QUERY_TERMS: usize = 64;

/// Maximum byte length of a working directory path (Bar v2 DoS cap).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Validated session-reference service configuration (`config.ts:11-20`, `index.ts:106-135`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SessionReferenceConfig {
    /// Maximum distinct source sessions referenced by one message (`1..=MAX_REFERENCES`).
    pub max_references: usize,
    /// Default host candidate-list limit (`1..=MAX_ALLOWED_CANDIDATE_LIMIT`).
    pub candidate_limit: usize,
    /// Explicit maximum rendered UTF-8 bytes per source; `None` uses the model-relative budget
    /// with a 64 KiB floor.
    pub max_reference_bytes: Option<usize>,
    /// Fraction of the model context window per source (`0.0..=1.0`), estimated at 4 bytes/token.
    pub reference_context_fraction: f64,
}

impl Default for SessionReferenceConfig {
    fn default() -> Self {
        Self {
            max_references: MAX_REFERENCES,
            candidate_limit: DEFAULT_CANDIDATE_LIMIT,
            max_reference_bytes: None,
            reference_context_fraction: DEFAULT_REFERENCE_CONTEXT_FRACTION,
        }
    }
}

impl SessionReferenceConfig {
    /// Construct and validate from optional raw signed/float configuration values
    /// (`index.ts:110-135`).
    pub fn from_raw(
        max_references: Option<i64>,
        candidate_limit: Option<i64>,
        max_reference_bytes: Option<i64>,
        reference_context_fraction: Option<f64>,
    ) -> Result<Self, SessionReferenceError> {
        let location =
            "harness-session-reference::config::from_raw (upstream: session-reference/src/index.ts:110-135)";
        let max_ref = match max_references {
            None => MAX_REFERENCES,
            Some(v) if v <= 0 => {
                return Err(SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: maxReferences must be a positive safe integer",
                    format!("1..={MAX_REFERENCES}"),
                    format!("maxReferences={v}"),
                    location,
                    "provide maxReferences between 1 and 3",
                ));
            }
            Some(v) => usize::try_from(v).map_err(|_| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: maxReferences out of platform range",
                    format!("1..={MAX_REFERENCES}"),
                    format!("maxReferences={v}"),
                    location,
                    "provide maxReferences between 1 and 3",
                )
            })?,
        };
        let cand_limit = match candidate_limit {
            None => DEFAULT_CANDIDATE_LIMIT,
            Some(v) if v <= 0 => {
                return Err(SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: candidateLimit must be a positive safe integer",
                    format!("1..={MAX_ALLOWED_CANDIDATE_LIMIT}"),
                    format!("candidateLimit={v}"),
                    location,
                    "provide a positive candidateLimit within MAX_ALLOWED_CANDIDATE_LIMIT",
                ));
            }
            Some(v) => usize::try_from(v).map_err(|_| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: candidateLimit out of platform range",
                    format!("1..={MAX_ALLOWED_CANDIDATE_LIMIT}"),
                    format!("candidateLimit={v}"),
                    location,
                    "provide a positive candidateLimit within MAX_ALLOWED_CANDIDATE_LIMIT",
                )
            })?,
        };
        let max_bytes = match max_reference_bytes {
            None => None,
            Some(v) if v <= 0 => {
                return Err(SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: maxReferenceBytes must be a positive safe integer",
                    format!("1..={MAX_ALLOWED_REFERENCE_BYTES}"),
                    format!("maxReferenceBytes={v}"),
                    location,
                    "provide a positive maxReferenceBytes within MAX_ALLOWED_REFERENCE_BYTES",
                ));
            }
            Some(v) => Some(usize::try_from(v).map_err(|_| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: maxReferenceBytes out of platform range",
                    format!("1..={MAX_ALLOWED_REFERENCE_BYTES}"),
                    format!("maxReferenceBytes={v}"),
                    location,
                    "provide a positive maxReferenceBytes within MAX_ALLOWED_REFERENCE_BYTES",
                )
            })?),
        };
        let cfg = Self {
            max_references: max_ref,
            candidate_limit: cand_limit,
            max_reference_bytes: max_bytes,
            reference_context_fraction: reference_context_fraction
                .unwrap_or(DEFAULT_REFERENCE_CONTEXT_FRACTION),
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all configuration invariants fail-closed (`index.ts:116-135`).
    pub fn validate(&self) -> Result<(), SessionReferenceError> {
        let location =
            "harness-session-reference::config::validate (upstream: session-reference/src/index.ts:116-135)";
        if self.max_references == 0 {
            return Err(SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                "session-reference: maxReferences must be a positive safe integer",
                format!("1..={MAX_REFERENCES}"),
                "maxReferences=0",
                location,
                "set maxReferences between 1 and 3",
            ));
        }
        if self.max_references > MAX_REFERENCES {
            return Err(SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                format!("session-reference: maxReferences must not exceed {MAX_REFERENCES}"),
                format!("1..={MAX_REFERENCES}"),
                format!("maxReferences={}", self.max_references),
                location,
                "set maxReferences to at most 3",
            ));
        }
        if self.candidate_limit == 0 || self.candidate_limit > MAX_ALLOWED_CANDIDATE_LIMIT {
            return Err(SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                "session-reference: candidateLimit must be a positive safe integer within bounds",
                format!("1..={MAX_ALLOWED_CANDIDATE_LIMIT}"),
                format!("candidateLimit={}", self.candidate_limit),
                location,
                "set candidateLimit between 1 and MAX_ALLOWED_CANDIDATE_LIMIT",
            ));
        }
        if let Some(limit) = self.max_reference_bytes {
            if limit == 0 || limit > MAX_ALLOWED_REFERENCE_BYTES {
                return Err(SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                    "session-reference: maxReferenceBytes must be a positive safe integer within bounds",
                    format!("1..={MAX_ALLOWED_REFERENCE_BYTES}"),
                    format!("maxReferenceBytes={limit}"),
                    location,
                    "set maxReferenceBytes between 1 and MAX_ALLOWED_REFERENCE_BYTES",
                ));
            }
        }
        if !self.reference_context_fraction.is_finite()
            || !(0.0..=1.0).contains(&self.reference_context_fraction)
        {
            return Err(SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidConfig,
                "session-reference: referenceContextFraction must be between zero and one",
                "finite f64 in 0.0..=1.0",
                format!("referenceContextFraction={}", self.reference_context_fraction),
                location,
                "set referenceContextFraction to a finite number in [0.0, 1.0]",
            ));
        }
        Ok(())
    }

    /// Compute the per-source rendered UTF-8 byte budget (`index.ts:342-358`).
    ///
    /// - When `max_reference_bytes` is explicitly configured, returns that exact value without
    ///   consulting `context_window_tokens`.
    /// - When `context_window_tokens` is `None` (absent LLM service, `NO_ADAPTER`, or missing
    ///   model context capacity), returns [`DEFAULT_MAX_REFERENCE_BYTES`] (65,536).
    /// - Otherwise returns `max(DEFAULT_MAX_REFERENCE_BYTES, floor(context_window * 4 * fraction))`
    ///   clamped to [`MAX_ALLOWED_REFERENCE_BYTES`].
    pub fn compute_reference_budget(
        &self,
        context_window_tokens: Option<u64>,
    ) -> Result<usize, SessionReferenceError> {
        self.validate()?;
        if let Some(explicit) = self.max_reference_bytes {
            return Ok(explicit);
        }
        let Some(window) = context_window_tokens else {
            return Ok(DEFAULT_MAX_REFERENCE_BYTES);
        };
        let raw_bytes = match window.checked_mul(BYTES_PER_TOKEN_HEURISTIC) {
            Some(b) => (b as f64) * self.reference_context_fraction,
            None => f64::INFINITY,
        };
        if !raw_bytes.is_finite() {
            return Ok(MAX_ALLOWED_REFERENCE_BYTES);
        }
        if raw_bytes <= 0.0 {
            return Ok(DEFAULT_MAX_REFERENCE_BYTES);
        }
        let floored = raw_bytes.floor();
        let bounded = if floored >= MAX_ALLOWED_REFERENCE_BYTES as f64 {
            MAX_ALLOWED_REFERENCE_BYTES
        } else {
            (floored as usize).max(DEFAULT_MAX_REFERENCE_BYTES)
        };
        Ok(bounded)
    }
}
