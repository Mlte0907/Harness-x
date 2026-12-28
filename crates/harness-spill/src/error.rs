//! Closed spill error codes and structured five-field error type.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill/src/index.ts:27-32` (`saveText` storage failures)
//!   - `upstream/dsh/packages/spill/spill-policy/src/index.ts:50-53,66-68,85,99-111`
//!     (config validation, missing image token calculator, inconsistent occurrence count,
//!     missing readable attachment path, missing session owner, missing `spillStore`, notice
//!     exceeding `maxInlineTokens`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed error code enum)
//!   - `AGENTS.md` §6 (structured five-field diagnostics; locators, retrieval hints, tool content,
//!     attachment paths, and session IDs are never echoed verbatim)

use std::fmt;

/// All closed `SpillErrorCode` wire strings.
pub const SPILL_ERROR_CODES: [&str; 11] = [
    "SPILL_INVALID_LOCATOR",
    "SPILL_INVALID_CONFIG",
    "SPILL_INVALID_REQUEST",
    "SPILL_MISSING_SESSION_OWNER",
    "SPILL_STORE_UNAVAILABLE",
    "SPILL_SAVE_FAILED",
    "SPILL_MISSING_IMAGE_PRICING",
    "SPILL_INCONSISTENT_IMAGE_PRICING",
    "SPILL_MISSING_IMAGE_ACCESS",
    "SPILL_NOTICE_EXCEEDS_BUDGET",
    "SPILL_LIMIT_EXCEEDED",
];

/// Closed error codes raised by `harness-spill`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SpillErrorCode {
    /// Branded `SpillLocator` is empty or exceeds maximum length.
    InvalidLocator,
    /// `SpillPolicyConfig.max_inline_tokens` is negative, fractional, non-finite, or unsafe.
    InvalidConfig,
    /// `SaveTextSpill` request fields are malformed or empty.
    InvalidRequest,
    /// Tool execution has no owning session header ID (`spill-policy/src/index.ts:99`).
    MissingSessionOwner,
    /// No `SpillStore` backend is loaded (`spill-policy/src/index.ts:101`).
    StoreUnavailable,
    /// Backend `save_text` failed (`spill/src/index.ts:29`).
    SaveFailed,
    /// Current model route has no image token calculator (`spill-policy/src/index.ts:66`).
    MissingImagePricing,
    /// Image token calculator returned a different count than image occurrences (`spill-policy/src/index.ts:68`).
    InconsistentImagePricing,
    /// An image block has no readable attachment path for recovery (`spill-policy/src/index.ts:85`).
    MissingImageAccess,
    /// Even a notice-only replacement exceeds `maxInlineTokens` (`spill-policy/src/index.ts:110`).
    NoticeExceedsBudget,
    /// Input content, block count, or arithmetic exceeded structural DoS bounds.
    LimitExceeded,
}

impl SpillErrorCode {
    /// Wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidLocator => "SPILL_INVALID_LOCATOR",
            Self::InvalidConfig => "SPILL_INVALID_CONFIG",
            Self::InvalidRequest => "SPILL_INVALID_REQUEST",
            Self::MissingSessionOwner => "SPILL_MISSING_SESSION_OWNER",
            Self::StoreUnavailable => "SPILL_STORE_UNAVAILABLE",
            Self::SaveFailed => "SPILL_SAVE_FAILED",
            Self::MissingImagePricing => "SPILL_MISSING_IMAGE_PRICING",
            Self::InconsistentImagePricing => "SPILL_INCONSISTENT_IMAGE_PRICING",
            Self::MissingImageAccess => "SPILL_MISSING_IMAGE_ACCESS",
            Self::NoticeExceedsBudget => "SPILL_NOTICE_EXCEEDS_BUDGET",
            Self::LimitExceeded => "SPILL_LIMIT_EXCEEDED",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "SPILL_INVALID_LOCATOR" => Some(Self::InvalidLocator),
            "SPILL_INVALID_CONFIG" => Some(Self::InvalidConfig),
            "SPILL_INVALID_REQUEST" => Some(Self::InvalidRequest),
            "SPILL_MISSING_SESSION_OWNER" => Some(Self::MissingSessionOwner),
            "SPILL_STORE_UNAVAILABLE" => Some(Self::StoreUnavailable),
            "SPILL_SAVE_FAILED" => Some(Self::SaveFailed),
            "SPILL_MISSING_IMAGE_PRICING" => Some(Self::MissingImagePricing),
            "SPILL_INCONSISTENT_IMAGE_PRICING" => Some(Self::InconsistentImagePricing),
            "SPILL_MISSING_IMAGE_ACCESS" => Some(Self::MissingImageAccess),
            "SPILL_NOTICE_EXCEEDS_BUDGET" => Some(Self::NoticeExceedsBudget),
            "SPILL_LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            _ => None,
        }
    }
}

impl fmt::Display for SpillErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field failure returned by `harness-spill` (`AGENTS.md` §6).
///
/// Raw locators, retrieval hints, attachment paths, tool content, and session IDs are never
/// echoed verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpillError {
    /// Closed error code.
    pub code: SpillErrorCode,
    /// Concise diagnostic message without sensitive content or host paths.
    pub message: String,
    /// Expected precondition or input shape.
    pub expected: String,
    /// Observed invalid state or redacted summary.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
}

impl SpillError {
    /// Construct a structured five-field spill error.
    pub fn new(
        code: SpillErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
        }
    }
}

impl fmt::Display for SpillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for SpillError {}
