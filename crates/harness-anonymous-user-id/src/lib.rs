//! `harness-anonymous-user-id` — Pure-`std` DeepSeek anonymous-user-id pure
//! logic: `.anonymous-user-id` file-name constant, case-insensitive 8-4-4-4-12
//! hex UUID validation, persisted-text parsing, creation/adoption resolution,
//! and bare-line serialization.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:15`
//!     (`AnonymousUserId` branded type)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:18`
//!     (`ANONYMOUS_USER_ID_FILE_NAME = '.anonymous-user-id'`)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:20`
//!     (`UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i`)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:33-44`
//!     (`readPersistedId` trim + UUID validation; absent/corrupt -> `None`)
//!   - `upstream/dsh/packages/identity/anonymous-user-id/src/index.ts:56-89`
//!     (`getOrCreateAnonymousUserId` persisted adoption, fresh generation,
//!     `${created}\n` bare-line serialization, exclusive-create conflict
//!     reread/winner adoption/overwrite fallback)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`,
//!     zero direct FS/Env/Random/Clock IO; persisted text and UUID generator
//!     are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for
//!     resolution source and persistence plan; invalid UUIDs cannot construct
//!     [`AnonymousUserId`])
//!   - `upstream/blood-guide/traps.txt:19-28` (input byte cap before scanning,
//!     zero panics on public APIs, structured five-field error per `AGENTS.md` §6)
//!   - Full UUID value never enters `Debug` (length only) or error fields.
//! - **Known differences** (`docs/tasks/M2-batch27.yaml`):
//!   - Filesystem I/O (`mkdirSync`/`readFileSync`/`writeFileSync` with `wx`),
//!     `DSH_HOME` env lookup, `crypto.randomUUID`, and process-lifetime memo
//!     caching are deferred to the host wiring batch.
//!   - Upstream casts the injected `randomUUID()` return value without
//!     re-checking `UUID_PATTERN` (`index.ts:65`); here generated values are
//!     validated and fail closed with [`AnonymousUserIdErrorCode::InvalidUuid`].
//!   - Persisted input longer than [`MAX_PERSISTED_INPUT_BYTES`] fails closed
//!     as invalid (`None`) without scanning (Bar v2); JS `trim` and Rust
//!     `str::trim` differ on a few rare Unicode whitespace code points.

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

/// File inside the harness home storing the id: a bare UUID line, no wrapper
/// format (`index.ts:18`).
pub const ANONYMOUS_USER_ID_FILE_NAME: &str = ".anonymous-user-id";

/// Exact ASCII byte length of a hyphenated 8-4-4-4-12 UUID (`index.ts:20`).
pub const UUID_LEN: usize = 36;

/// Bar v2 cap on persisted text bytes scanned before rejecting as corrupt.
pub const MAX_PERSISTED_INPUT_BYTES: usize = 4096;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnonymousUserIdErrorCode {
    /// Value did not match the 8-4-4-4-12 hex UUID syntax (`index.ts:20`).
    InvalidUuid,
    /// Input exceeded the Bar v2 byte cap before scanning.
    InputTooLarge,
}

impl AnonymousUserIdErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidUuid => "INVALID_UUID",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
        }
    }

    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_UUID" => Some(Self::InvalidUuid),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            _ => None,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidUuid => "supply a 36-byte ASCII 8-4-4-4-12 hexadecimal UUID",
            Self::InputTooLarge => "bound persisted id input within MAX_PERSISTED_INPUT_BYTES",
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries raw UUID or
/// file contents.
#[derive(Clone, PartialEq, Eq)]
pub struct AnonymousUserIdError {
    /// Machine-routable failure class.
    pub code: AnonymousUserIdErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (lengths only, never raw value).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl AnonymousUserIdError {
    fn new(
        code: AnonymousUserIdErrorCode,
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
        HarnessError::new(
            ErrorCode::InvalidId,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for AnonymousUserIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnonymousUserIdError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for AnonymousUserIdError {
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

impl std::error::Error for AnonymousUserIdError {}

/// Validate an exact 8-4-4-4-12 ASCII hex UUID (case-insensitive), matching
/// `UUID_PATTERN` (`index.ts:20`).
pub fn is_valid_uuid(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() != UUID_LEN {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_hyphen_pos = matches!(idx, 8 | 13 | 18 | 23);
        if is_hyphen_pos {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validated harness-home-scoped anonymous user id (`index.ts:15`).
///
/// `Debug` redacts the identifier value (reporting only length) so logs and
/// panic diagnostics never leak the full id.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AnonymousUserId(String);

impl AnonymousUserId {
    /// Validate and wrap an exact 8-4-4-4-12 hex UUID (`index.ts:20`).
    /// Preserves original ASCII hex case, matching upstream `readPersistedId`
    /// (`index.ts:42-43`).
    pub fn parse(raw: &str) -> Result<Self, AnonymousUserIdError> {
        if !is_valid_uuid(raw) {
            return Err(AnonymousUserIdError::new(
                AnonymousUserIdErrorCode::InvalidUuid,
                "36-byte ASCII UUID (8-4-4-4-12 hex)",
                format!("len={}", raw.len()),
                "harness-anonymous-user-id::AnonymousUserId::parse (index.ts:20)",
            ));
        }
        Ok(Self(raw.to_string()))
    }

    /// Borrow the validated UUID string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned UUID string.
    pub fn into_inner(self) -> String {
        self.0
    }

    /// Serialize as the on-disk bare UUID line (`${id}\n`, `index.ts:68,78`).
    pub fn to_persisted_line(&self) -> String {
        let mut out = String::with_capacity(UUID_LEN + 1);
        out.push_str(&self.0);
        out.push('\n');
        out
    }
}

impl fmt::Debug for AnonymousUserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnonymousUserId")
            .field("len", &self.0.len())
            .finish()
    }
}

impl fmt::Display for AnonymousUserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse persisted `.anonymous-user-id` file text (`index.ts:33-44`):
/// trims surrounding whitespace and validates against the 8-4-4-4-12 hex UUID
/// pattern. Returns `None` when empty, corrupt, or exceeding
/// [`MAX_PERSISTED_INPUT_BYTES`].
pub fn parse_persisted_id(text: &str) -> Option<AnonymousUserId> {
    if text.len() > MAX_PERSISTED_INPUT_BYTES {
        return None;
    }
    let trimmed = text.trim();
    AnonymousUserId::parse(trimmed).ok()
}

/// Serialize one validated anonymous user id for persistence (`index.ts:68,78`):
/// bare UUID followed by a single `\n`.
pub fn serialize_persisted_id(id: &AnonymousUserId) -> String {
    id.to_persisted_line()
}

/// Provenance of the resolved anonymous user id (`index.ts:62-86`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnonymousUserIdSource {
    /// Adopted directly from valid persisted file content (`index.ts:62`).
    Persisted,
    /// Minted from the injected generator because persisted content was absent
    /// or corrupt (`index.ts:63-65`).
    Generated,
    /// Adopted from a concurrent process's write after exclusive-create failed
    /// (`index.ts:74-75`).
    ConcurrentWinner,
}

/// Host persistence action prescribed by pure resolution (`index.ts:66-85`).
///
/// `Debug` redacts the serialized payload (reporting only byte length).
#[derive(Clone, PartialEq, Eq)]
pub enum PersistPlan {
    /// No write required (persisted id or concurrent winner adopted).
    None,
    /// Create parent directory and write exclusively (`wx`, `index.ts:67-68`).
    WriteExclusive {
        /// Target file name inside harness home (`.anonymous-user-id`).
        file_name: &'static str,
        /// Bare UUID line (`<uuid>\n`).
        content: String,
    },
    /// Best-effort overwrite after exclusive-create failed and reread was
    /// absent/corrupt (`index.ts:77-83`).
    Overwrite {
        /// Target file name inside harness home (`.anonymous-user-id`).
        file_name: &'static str,
        /// Bare UUID line (`<uuid>\n`).
        content: String,
    },
}

impl fmt::Debug for PersistPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => write!(f, "None"),
            Self::WriteExclusive { file_name, content } => f
                .debug_struct("WriteExclusive")
                .field("file_name", file_name)
                .field("content_len", &content.len())
                .finish(),
            Self::Overwrite { file_name, content } => f
                .debug_struct("Overwrite")
                .field("file_name", file_name)
                .field("content_len", &content.len())
                .finish(),
        }
    }
}

/// Pure resolution output for [`resolve_anonymous_user_id`] and
/// [`settle_exclusive_create_conflict`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnonymousUserIdResolution {
    /// Resolved anonymous user id.
    pub id: AnonymousUserId,
    /// How the id was obtained.
    pub source: AnonymousUserIdSource,
    /// Persistence action for the host layer to perform.
    pub persist: PersistPlan,
}

/// Pure resolution decision mirroring `getOrCreateAnonymousUserId`
/// (`index.ts:62-68`):
/// - If `persisted` contains a valid UUID (after trim, within
///   [`MAX_PERSISTED_INPUT_BYTES`]), adopt it without calling `generate`.
/// - Otherwise invoke `generate()`, validate the generated UUID fail-closed,
///   and prescribe [`PersistPlan::WriteExclusive`] with `<uuid>\n`.
pub fn resolve_anonymous_user_id<F>(
    persisted: Option<&str>,
    generate: F,
) -> Result<AnonymousUserIdResolution, AnonymousUserIdError>
where
    F: FnOnce() -> String,
{
    if let Some(id) = persisted.and_then(parse_persisted_id) {
        return Ok(AnonymousUserIdResolution {
            id,
            source: AnonymousUserIdSource::Persisted,
            persist: PersistPlan::None,
        });
    }
    let generated_raw = generate();
    if generated_raw.len() > MAX_PERSISTED_INPUT_BYTES {
        return Err(AnonymousUserIdError::new(
            AnonymousUserIdErrorCode::InputTooLarge,
            format!("generated UUID <= {MAX_PERSISTED_INPUT_BYTES} bytes"),
            format!("len={}", generated_raw.len()),
            "harness-anonymous-user-id::resolve_anonymous_user_id (index.ts:64-65)",
        ));
    }
    let id = AnonymousUserId::parse(&generated_raw).map_err(|_| {
        AnonymousUserIdError::new(
            AnonymousUserIdErrorCode::InvalidUuid,
            "36-byte ASCII UUID (8-4-4-4-12 hex) from generator",
            format!("len={}", generated_raw.len()),
            "harness-anonymous-user-id::resolve_anonymous_user_id (index.ts:64-65)",
        )
    })?;
    let content = id.to_persisted_line();
    Ok(AnonymousUserIdResolution {
        id,
        source: AnonymousUserIdSource::Generated,
        persist: PersistPlan::WriteExclusive {
            file_name: ANONYMOUS_USER_ID_FILE_NAME,
            content,
        },
    })
}

/// Pure conflict settlement after a `wx` write fails (`index.ts:69-85`):
/// - If `reread_persisted` contains a valid UUID, adopt that concurrent winner
///   with [`PersistPlan::None`].
/// - Otherwise retain `created` and prescribe best-effort
///   [`PersistPlan::Overwrite`] (if that write also fails on a read-only home,
///   the host still returns `created` in memory).
pub fn settle_exclusive_create_conflict(
    created: AnonymousUserId,
    reread_persisted: Option<&str>,
) -> AnonymousUserIdResolution {
    if let Some(winner) = reread_persisted.and_then(parse_persisted_id) {
        return AnonymousUserIdResolution {
            id: winner,
            source: AnonymousUserIdSource::ConcurrentWinner,
            persist: PersistPlan::None,
        };
    }
    let content = created.to_persisted_line();
    AnonymousUserIdResolution {
        id: created,
        source: AnonymousUserIdSource::Generated,
        persist: PersistPlan::Overwrite {
            file_name: ANONYMOUS_USER_ID_FILE_NAME,
            content,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOWER_UUID: &str = "01234567-89ab-4cde-8f01-23456789abcd";
    const UPPER_UUID: &str = "01234567-89AB-4CDE-8F01-23456789ABCD";
    const MIXED_UUID: &str = "AaBbCcDd-0123-4567-89aB-cDeF01234567";

    #[test]
    fn constants_caps_and_uuid_validation() {
        assert_eq!(ANONYMOUS_USER_ID_FILE_NAME, ".anonymous-user-id");
        assert_eq!(declared_caps().len(), 0);
        assert!(is_valid_uuid(LOWER_UUID));
        assert!(is_valid_uuid(UPPER_UUID));
        assert!(is_valid_uuid(MIXED_UUID));

        // Invalid shapes: empty, wrong length, bad hyphens, non-hex, non-ASCII, 36-byte CJK, NUL.
        for bad in [
            "",
            "not-a-uuid",
            "01234567-89ab-4cde-8f01-23456789abc",
            "01234567-89ab-4cde-8f01-23456789abcde",
            "01234567_89ab-4cde-8f01-23456789abcd",
            "01234567-89ab-4cde-8f01-23456789abcg",
            "01234567-89ab-4cde-8f01-23456789ab你好",
            "你好世界你好世界你好世界", // 36 UTF-8 bytes, all non-ASCII
            "01234567-89ab-4cde-8f01-23456789abc\0",
            " 01234567-89ab-4cde-8f01-23456789abcd ",
        ] {
            assert!(!is_valid_uuid(bad), "should reject {bad:?}");
            assert_eq!(
                AnonymousUserId::parse(bad).unwrap_err().code,
                AnonymousUserIdErrorCode::InvalidUuid
            );
        }
        let id = AnonymousUserId::parse(LOWER_UUID).unwrap();
        assert_eq!(id.to_string(), LOWER_UUID);
        assert_eq!(id.into_inner(), LOWER_UUID);
    }

    #[test]
    fn persisted_parsing_trims_and_preserves_case() {
        let parsed = parse_persisted_id(&format!("  \t{UPPER_UUID}\r\n\n")).unwrap();
        assert_eq!(parsed.as_str(), UPPER_UUID);
        assert_eq!(serialize_persisted_id(&parsed), format!("{UPPER_UUID}\n"));

        assert_eq!(parse_persisted_id(""), None);
        assert_eq!(parse_persisted_id("   \n\t "), None);
        assert_eq!(parse_persisted_id("corrupt\n"), None);
        assert_eq!(parse_persisted_id("你好世界\n"), None);

        // Oversized input fails closed without scanning.
        let huge = format!("{}{LOWER_UUID}", " ".repeat(MAX_PERSISTED_INPUT_BYTES + 1));
        assert_eq!(parse_persisted_id(&huge), None);
    }

    #[test]
    fn resolution_adopts_persisted_without_calling_generator() {
        let mut called = false;
        let res = resolve_anonymous_user_id(Some(&format!("  {LOWER_UUID}\n")), || {
            called = true;
            UPPER_UUID.to_string()
        })
        .unwrap();
        assert!(!called);
        assert_eq!(res.id.as_str(), LOWER_UUID);
        assert_eq!(res.source, AnonymousUserIdSource::Persisted);
        assert_eq!(res.persist, PersistPlan::None);
    }

    #[test]
    fn resolution_generates_when_absent_or_corrupt_and_fails_closed_on_bad_generator() {
        let from_none = resolve_anonymous_user_id(None, || LOWER_UUID.to_string()).unwrap();
        assert_eq!(from_none.id.as_str(), LOWER_UUID);
        assert_eq!(from_none.source, AnonymousUserIdSource::Generated);
        assert_eq!(
            from_none.persist,
            PersistPlan::WriteExclusive {
                file_name: ANONYMOUS_USER_ID_FILE_NAME,
                content: format!("{LOWER_UUID}\n"),
            }
        );

        let from_corrupt =
            resolve_anonymous_user_id(Some("not-a-uuid\n"), || UPPER_UUID.to_string()).unwrap();
        assert_eq!(from_corrupt.id.as_str(), UPPER_UUID);
        assert_eq!(from_corrupt.source, AnonymousUserIdSource::Generated);

        let bad_gen = resolve_anonymous_user_id(None, || "bad-uuid".to_string()).unwrap_err();
        assert_eq!(bad_gen.code, AnonymousUserIdErrorCode::InvalidUuid);
        assert!(!format!("{bad_gen:?}").contains("bad-uuid"));
        assert!(!bad_gen.to_string().contains("bad-uuid"));
        assert_eq!(bad_gen.into_harness_error().code, ErrorCode::InvalidId);

        let huge_gen = resolve_anonymous_user_id(None, || {
            "a".repeat(MAX_PERSISTED_INPUT_BYTES + 10)
        })
        .unwrap_err();
        assert_eq!(huge_gen.code, AnonymousUserIdErrorCode::InputTooLarge);
    }

    #[test]
    fn conflict_settlement_adopts_winner_or_falls_back_to_overwrite() {
        let created = AnonymousUserId::parse(LOWER_UUID).unwrap();
        let winner = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

        let won = settle_exclusive_create_conflict(created.clone(), Some(&format!("{winner}\n")));
        assert_eq!(won.id.as_str(), winner);
        assert_eq!(won.source, AnonymousUserIdSource::ConcurrentWinner);
        assert_eq!(won.persist, PersistPlan::None);

        let fallback = settle_exclusive_create_conflict(created.clone(), Some("still-corrupt\n"));
        assert_eq!(fallback.id, created);
        assert_eq!(fallback.source, AnonymousUserIdSource::Generated);
        assert_eq!(
            fallback.persist,
            PersistPlan::Overwrite {
                file_name: ANONYMOUS_USER_ID_FILE_NAME,
                content: format!("{LOWER_UUID}\n"),
            }
        );

        let absent = settle_exclusive_create_conflict(created.clone(), None);
        assert_eq!(absent.id, created);
        assert_eq!(absent.source, AnonymousUserIdSource::Generated);
    }

    #[test]
    fn debug_redacts_full_id_across_types() {
        let id = AnonymousUserId::parse(LOWER_UUID).unwrap();
        let dbg_id = format!("{id:?}");
        assert!(!dbg_id.contains(LOWER_UUID));
        assert!(!dbg_id.contains("01234567"));
        assert!(dbg_id.contains("36"));

        let res = resolve_anonymous_user_id(None, || LOWER_UUID.to_string()).unwrap();
        let dbg_res = format!("{res:?}");
        assert!(!dbg_res.contains(LOWER_UUID));
        assert!(!dbg_res.contains("01234567"));
        assert!(dbg_res.contains("37"));
    }

    #[test]
    fn error_code_roundtrip() {
        for code in [
            AnonymousUserIdErrorCode::InvalidUuid,
            AnonymousUserIdErrorCode::InputTooLarge,
        ] {
            assert_eq!(AnonymousUserIdErrorCode::parse(code.as_str()), Some(code));
        }
        assert_eq!(AnonymousUserIdErrorCode::parse("UNKNOWN"), None);
    }
}
