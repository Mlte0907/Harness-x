//! Credentials document failure vocabularies and cross-process failure
//! projection parser.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials-local/src/document-recovery.ts:24-228`
//!   (`CREDENTIALS_DOCUMENT_ERROR_CODES`, `CredentialsDocumentErrorCode`,
//!   `CredentialsDocumentIssue`, `CredentialsDocumentFailure`,
//!   `RECOVERY_ADVICE`, `MAX_FAILURE_KEY_CHARS`, `MAX_FAILURE_PATH_CHARS`,
//!   `ENTRY_NAME_PATTERNS`, `parseCredentialsDocumentFailure`,
//!   backup path format `<path>.bak-<timestamp>[-<ordinal>]`)

use std::fmt;
use std::str::FromStr;

use harness_credentials::{is_credential_ref_name, parse_credential_key};
use harness_types::JsonValue;

use crate::{LocalCredentialsError, LocalCredentialsErrorCode};

/// Exact upstream machine-routable document error code strings
/// (`document-recovery.ts:24-27`).
pub const CREDENTIALS_DOCUMENT_ERROR_CODES: [&str; 2] = [
    "CREDENTIALS_DOCUMENT_INVALID",
    "CREDENTIALS_DOCUMENT_RESET_FAILED",
];

/// Appended to every invalid-document rejection (`document-recovery.ts:58-59`).
pub const RECOVERY_ADVICE: &str = "Fix the file, or rename it to start with no saved credentials; \
    sign-ins and API keys then need to be set up again.";

/// Longest entry name carried across a process boundary; longer names are
/// omitted (`document-recovery.ts:62`).
pub const MAX_FAILURE_KEY_CHARS: usize = 128;

/// Longest document path accepted from another process (`document-recovery.ts:75`).
pub const MAX_FAILURE_PATH_CHARS: usize = 4_096;

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), matching `Number.isSafeInteger`
/// in `isPosition` (`document-recovery.ts:128`).
pub const MAX_SAFE_POSITION: i64 = (1i64 << 53) - 1;

/// Machine-routable credentials document failure code (`document-recovery.ts:24-30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialsDocumentErrorCode {
    /// `'CREDENTIALS_DOCUMENT_INVALID'`
    Invalid,
    /// `'CREDENTIALS_DOCUMENT_RESET_FAILED'`
    ResetFailed,
}

impl CredentialsDocumentErrorCode {
    /// Both error codes in upstream order (`document-recovery.ts:24-27`).
    pub const ALL: [Self; 2] = [Self::Invalid, Self::ResetFailed];

    /// Stable upstream wire code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "CREDENTIALS_DOCUMENT_INVALID",
            Self::ResetFailed => "CREDENTIALS_DOCUMENT_RESET_FAILED",
        }
    }

    /// Parse one wire code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "CREDENTIALS_DOCUMENT_INVALID" => Some(Self::Invalid),
            "CREDENTIALS_DOCUMENT_RESET_FAILED" => Some(Self::ResetFailed),
            _ => None,
        }
    }
}

impl fmt::Display for CredentialsDocumentErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialsDocumentErrorCode {
    type Err = LocalCredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidVocabulary,
                "CREDENTIALS_DOCUMENT_INVALID or CREDENTIALS_DOCUMENT_RESET_FAILED",
                format!("raw_len={}", s.len()),
                "harness-credentials-local::CredentialsDocumentErrorCode::from_str (document-recovery.ts:24-30)",
            )
        })
    }
}

/// Discriminant kind of [`CredentialsDocumentIssue`] (`document-recovery.ts:41-50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialsDocumentIssueKind {
    /// `'syntax'`
    Syntax,
    /// `'version'`
    Version,
    /// `'entry'`
    Entry,
    /// `'content'`
    Content,
}

impl CredentialsDocumentIssueKind {
    /// All 4 issue kinds in upstream order (`document-recovery.ts:41-50`).
    pub const ALL: [Self; 4] = [Self::Syntax, Self::Version, Self::Entry, Self::Content];

    /// Stable upstream wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Version => "version",
            Self::Entry => "entry",
            Self::Content => "content",
        }
    }

    /// Parse one wire issue kind string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "syntax" => Some(Self::Syntax),
            "version" => Some(Self::Version),
            "entry" => Some(Self::Entry),
            "content" => Some(Self::Content),
            _ => None,
        }
    }
}

impl fmt::Display for CredentialsDocumentIssueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialsDocumentIssueKind {
    type Err = LocalCredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidVocabulary,
                "one of syntax, version, entry, content",
                format!("raw_len={}", s.len()),
                "harness-credentials-local::CredentialsDocumentIssueKind::from_str (document-recovery.ts:41-50)",
            )
        })
    }
}

/// Document section containing an entry (`document-recovery.ts:45`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DocumentSection {
    /// `'refs'`
    Refs,
    /// `'records'`
    Records,
}

impl DocumentSection {
    /// Both sections in upstream order (`document-recovery.ts:45`).
    pub const ALL: [Self; 2] = [Self::Refs, Self::Records];

    /// Stable upstream wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Refs => "refs",
            Self::Records => "records",
        }
    }

    /// Parse one section wire string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "refs" => Some(Self::Refs),
            "records" => Some(Self::Records),
            _ => None,
        }
    }

    /// Whether `key` fits this section's admitted-name grammar
    /// (`document-recovery.ts:69-72`).
    pub fn admits_entry_key(self, key: &str) -> bool {
        if key.len() > MAX_FAILURE_KEY_CHARS {
            return false;
        }
        match self {
            Self::Refs => is_credential_ref_name(key),
            Self::Records => parse_credential_key(key).is_ok(),
        }
    }
}

impl fmt::Display for DocumentSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DocumentSection {
    type Err = LocalCredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidVocabulary,
                "refs or records",
                format!("raw_len={}", s.len()),
                "harness-credentials-local::DocumentSection::from_str (document-recovery.ts:45)",
            )
        })
    }
}

/// Why a credentials document was rejected, free of secret values
/// (`document-recovery.ts:41-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialsDocumentIssue {
    /// Text is not valid YAML; optional 1-based line/column of first parser error.
    Syntax {
        /// Optional 1-based line number.
        line: Option<u64>,
        /// Optional 1-based column number.
        column: Option<u64>,
    },
    /// Document declares an unsupported layout version.
    Version,
    /// One `refs` or `records` entry is not admissible. `key` is populated only
    /// when admitted by the section grammar.
    Entry {
        /// Section containing the rejected entry.
        section: DocumentSection,
        /// Admitted entry name, omitted when outside grammar or too long.
        key: Option<String>,
        /// Optional 1-based line number.
        line: Option<u64>,
        /// Optional 1-based column number.
        column: Option<u64>,
    },
    /// Document is valid YAML in a layout this build does not recognize.
    Content,
}

impl CredentialsDocumentIssue {
    /// Discriminant kind of this issue.
    pub const fn kind(&self) -> CredentialsDocumentIssueKind {
        match self {
            Self::Syntax { .. } => CredentialsDocumentIssueKind::Syntax,
            Self::Version => CredentialsDocumentIssueKind::Version,
            Self::Entry { .. } => CredentialsDocumentIssueKind::Entry,
            Self::Content => CredentialsDocumentIssueKind::Content,
        }
    }
}

/// A rejected document as it crosses a process boundary (`document-recovery.ts:53-56`).
///
/// `Debug` redacts `path` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialsDocumentFailure {
    /// Path of the rejected document (bounded by [`MAX_FAILURE_PATH_CHARS`]).
    pub path: String,
    /// Classified rejection reason.
    pub issue: CredentialsDocumentIssue,
}

impl fmt::Debug for CredentialsDocumentFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialsDocumentFailure")
            .field("path_len", &self.path.len())
            .field("issue", &self.issue)
            .finish()
    }
}

fn parse_optional_position(value: Option<&JsonValue>) -> Result<Option<u64>, ()> {
    match value {
        None => Ok(None),
        Some(JsonValue::Int(n)) if *n > 0 && *n <= MAX_SAFE_POSITION => Ok(Some(*n as u64)),
        Some(JsonValue::Float(f))
            if f.is_finite()
                && f.fract() == 0.0
                && *f >= 1.0
                && *f <= (MAX_SAFE_POSITION as f64) =>
        {
            Ok(Some(*f as u64))
        }
        _ => Err(()),
    }
}

fn parse_issue(value: &JsonValue) -> Option<CredentialsDocumentIssue> {
    let JsonValue::Object(map) = value else {
        return None;
    };
    let JsonValue::String(kind) = map.get("kind")? else {
        return None;
    };
    match kind.as_str() {
        "syntax" => {
            let line = parse_optional_position(map.get("line")).ok()?;
            let column = parse_optional_position(map.get("column")).ok()?;
            Some(CredentialsDocumentIssue::Syntax { line, column })
        }
        "version" => Some(CredentialsDocumentIssue::Version),
        "entry" => {
            let JsonValue::String(section_raw) = map.get("section")? else {
                return None;
            };
            let section = DocumentSection::parse(section_raw)?;
            let line = parse_optional_position(map.get("line")).ok()?;
            let column = parse_optional_position(map.get("column")).ok()?;
            // Key outside grammar, non-string, or > MAX_FAILURE_KEY_CHARS is
            // silently omitted without dropping the failure (`document-recovery.ts:144-149`).
            let key = match map.get("key") {
                Some(JsonValue::String(candidate)) if section.admits_entry_key(candidate) => {
                    Some(candidate.clone())
                }
                _ => None,
            };
            Some(CredentialsDocumentIssue::Entry {
                section,
                key,
                line,
                column,
            })
        }
        "content" => Some(CredentialsDocumentIssue::Content),
        _ => None,
    }
}

/// Validate a [`CredentialsDocumentFailure`] received from another process
/// (`document-recovery.ts:157-166`).
///
/// - Rejects (`None`) missing/non-string/empty/overlong `path` (`> MAX_FAILURE_PATH_CHARS`),
///   missing/invalid `issue`, unknown `kind`/`section`, or non-positive/non-integer positions.
/// - Retains only declared fields, stripping any unknown properties.
/// - Omits an `entry.key` that exceeds [`MAX_FAILURE_KEY_CHARS`], is non-string,
///   or falls outside its section's admitted-name grammar.
pub fn parse_credentials_document_failure(
    value: &JsonValue,
) -> Option<CredentialsDocumentFailure> {
    let JsonValue::Object(map) = value else {
        return None;
    };
    let JsonValue::String(path) = map.get("path")? else {
        return None;
    };
    // Fast byte bound before char counting (UTF-8 char is at most 4 bytes).
    let max_path_bytes = MAX_FAILURE_PATH_CHARS.checked_mul(4)?;
    if path.is_empty() || path.len() > max_path_bytes {
        return None;
    }
    if path.encode_utf16().count() > MAX_FAILURE_PATH_CHARS {
        return None;
    }
    let issue = parse_issue(map.get("issue")?)?;
    Some(CredentialsDocumentFailure {
        path: path.clone(),
        issue,
    })
}

/// Pure backup filename generator mirroring `resetCredentialsDocument`
/// (`document-recovery.ts:223-226`):
/// - `ordinal == 0` -> `<path>.bak-<timestamp_ms>`
/// - `ordinal >= 1` -> `<path>.bak-<timestamp_ms>-<ordinal>`
pub fn format_backup_path_candidate(
    path: &str,
    timestamp_ms: u64,
    ordinal: u32,
) -> Result<String, LocalCredentialsError> {
    if path.is_empty() || path.len() > MAX_FAILURE_PATH_CHARS || path.bytes().any(|b| b == 0) {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InvalidSpec,
            format!("non-empty NUL-free path <= {MAX_FAILURE_PATH_CHARS} bytes"),
            format!("path_len={}", path.len()),
            "harness-credentials-local::format_backup_path_candidate (document-recovery.ts:223-226)",
        ));
    }
    let candidate = if ordinal == 0 {
        format!("{path}.bak-{timestamp_ms}")
    } else {
        format!("{path}.bak-{timestamp_ms}-{ordinal}")
    };
    if candidate.len() > MAX_FAILURE_PATH_CHARS {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("backup path length <= {MAX_FAILURE_PATH_CHARS} bytes"),
            format!("backup_path_len={}", candidate.len()),
            "harness-credentials-local::format_backup_path_candidate (document-recovery.ts:223-226)",
        ));
    }
    Ok(candidate)
}
