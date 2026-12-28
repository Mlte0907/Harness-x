//! Pure API-key shape validation (`credentials/src/api-key.ts`).
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:1-42`
//!   (`LEGAL_API_KEY`, `ApiKeyRejection`, `ApiKeyCheck`, `normalizeApiKey`)
//! - Known difference: valid checks return [`ApiKeyShape`] (trimmed byte length
//!   and trimming flag) without retaining the raw API key string.

use std::fmt;
use std::str::FromStr;

use crate::{CredentialsError, CredentialsErrorCode};

/// Bar v2 byte cap on a candidate API key supplied to [`normalize_api_key`].
pub const MAX_API_KEY_BYTES: usize = 16_384;

/// Why a supplied API key cannot be used (`credentials/src/api-key.ts:19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiKeyRejection {
    /// `'empty'` — empty after trimming surrounding whitespace.
    Empty,
    /// `'illegalCharacters'` — contains bytes outside printable ASCII `0x21..=0x7E`.
    IllegalCharacters,
}

impl ApiKeyRejection {
    /// Both upstream rejection variants in source order (`api-key.ts:19`).
    pub const ALL: [Self; 2] = [Self::Empty, Self::IllegalCharacters];

    /// Stable upstream wire string (`api-key.ts:19`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::IllegalCharacters => "illegalCharacters",
        }
    }

    /// Parse one wire rejection string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "empty" => Some(Self::Empty),
            "illegalCharacters" => Some(Self::IllegalCharacters),
            _ => None,
        }
    }
}

impl fmt::Display for ApiKeyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiKeyRejection {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            CredentialsError::new(
                CredentialsErrorCode::InvalidVocabulary,
                "one of empty, illegalCharacters",
                format!("raw_len={}", s.len()),
                "harness-credentials::ApiKeyRejection::from_str (api-key.ts:19)",
            )
        })
    }
}

/// Non-secret shape summary of an accepted API key (`api-key.ts:22-24`).
///
/// Retains only lengths/flags — never stores the raw key text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ApiKeyShape {
    /// Byte length of the trimmed printable-ASCII key (always `>= 1`).
    pub trimmed_len: usize,
    /// Whether leading or trailing whitespace was trimmed.
    pub was_trimmed: bool,
}

/// The verdict on one supplied API key (`credentials/src/api-key.ts:22-24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiKeyCheck {
    /// Well-formed printable-ASCII key; holds shape metadata only, never the secret value.
    Valid(ApiKeyShape),
    /// Rejected with the exact upstream [`ApiKeyRejection`] reason.
    Rejected(ApiKeyRejection),
}

impl ApiKeyCheck {
    /// Whether the supplied key was accepted.
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Valid(_))
    }

    /// Rejection reason when rejected.
    pub const fn rejection(self) -> Option<ApiKeyRejection> {
        match self {
            Self::Valid(_) => None,
            Self::Rejected(reason) => Some(reason),
        }
    }

    /// Shape summary when accepted.
    pub const fn shape(self) -> Option<ApiKeyShape> {
        match self {
            Self::Valid(shape) => Some(shape),
            Self::Rejected(_) => None,
        }
    }
}

/// Judge one supplied API key, trimming surrounding whitespace first
/// (`credentials/src/api-key.ts:37-42`).
///
/// Enforces [`MAX_API_KEY_BYTES`] before scanning. Never stores or echoes the
/// key value in the returned shape or error.
pub fn normalize_api_key(raw: &str) -> Result<ApiKeyCheck, CredentialsError> {
    if raw.len() > MAX_API_KEY_BYTES {
        return Err(CredentialsError::new(
            CredentialsErrorCode::InputTooLarge,
            format!("API key candidate length <= {MAX_API_KEY_BYTES} bytes"),
            format!("candidate_len={}", raw.len()),
            "harness-credentials::normalize_api_key (credentials/src/api-key.ts:37-42)",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(ApiKeyCheck::Rejected(ApiKeyRejection::Empty));
    }
    if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Ok(ApiKeyCheck::Rejected(ApiKeyRejection::IllegalCharacters));
    }
    Ok(ApiKeyCheck::Valid(ApiKeyShape {
        trimmed_len: trimmed.len(),
        was_trimmed: trimmed.len() != raw.len(),
    }))
}
