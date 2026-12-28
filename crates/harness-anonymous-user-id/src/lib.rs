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
//! - **Known differences** (`docs/tasks/M2-batch27.yaml`, `docs/tasks/M2-batch28.yaml`):
//!   - Filesystem I/O (`mkdirSync`/`readFileSync`/`writeFileSync` with `wx`),
//!     `DSH_HOME` env lookup, `crypto.randomUUID`, and process-lifetime memo
//!     caching are deferred to the host wiring batch.
//!   - Upstream casts the injected `randomUUID()` return value without
//!     re-checking `UUID_PATTERN` (`index.ts:65`); here generated values are
//!     validated and fail closed with [`AnonymousUserIdErrorCode::InvalidUuid`].
//!   - Persisted input longer than [`MAX_PERSISTED_INPUT_BYTES`] fails closed
//!     as invalid (`None`) without scanning (Bar v2); JS `trim` and Rust
//!     `str::trim` differ on a few rare Unicode whitespace code points.
//!   - Batch27 A1 disposition (`docs/tasks/M2-batch28.yaml`): [`is_valid_uuid`]
//!     is intentionally NOT tightened to check RFC 4122/9562 version/variant
//!     nibbles so persisted ids accepted by upstream `UUID_PATTERN` (`index.ts:20`)
//!     are never rejected; pure diagnostic queries [`uuid_version`] and
//!     [`uuid_variant`] are provided for host-batch inspection.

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
///
/// Intentionally does not restrict RFC 4122/9562 version or variant nibbles
/// so ids accepted by upstream remain accepted; use [`uuid_version`] and
/// [`uuid_variant`] for pure diagnostic inspection (batch27 A1).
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

fn decode_ascii_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// RFC 4122 / RFC 9562 UUID variant classification decoded from the variant
/// nibble (byte index 19 of an 8-4-4-4-12 UUID string; batch27 A1 diagnostic
/// query).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UuidVariant {
    /// `0xxx` (`0x0..=0x7`): NCS backward compatibility.
    Ncs,
    /// `10xx` (`0x8..=0xB`): RFC 4122 / RFC 9562 standard variant.
    Rfc4122,
    /// `110x` (`0xC..=0xD`): Microsoft COM/DCOM backward compatibility.
    Microsoft,
    /// `111x` (`0xE..=0xF`): Reserved for future definition.
    Future,
}

impl UuidVariant {
    /// Stable lowercase diagnostic label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ncs => "ncs",
            Self::Rfc4122 => "rfc4122",
            Self::Microsoft => "microsoft",
            Self::Future => "future",
        }
    }
}

/// Pure diagnostic query: extract the 4-bit version nibble (`0..=15`) from
/// byte index 14 of a valid 8-4-4-4-12 hex UUID string (batch27 A1).
///
/// Returns `None` if `raw` does not satisfy [`is_valid_uuid`]. Does not alter
/// [`is_valid_uuid`] admission semantics.
pub fn uuid_version(raw: &str) -> Option<u8> {
    if !is_valid_uuid(raw) {
        return None;
    }
    raw.as_bytes().get(14).copied().and_then(decode_ascii_hex_nibble)
}

/// Pure diagnostic query: classify the RFC 4122/9562 variant from the 4-bit
/// variant nibble at byte index 19 of a valid 8-4-4-4-12 hex UUID string
/// (batch27 A1).
///
/// Returns `None` if `raw` does not satisfy [`is_valid_uuid`]. Does not alter
/// [`is_valid_uuid`] admission semantics.
pub fn uuid_variant(raw: &str) -> Option<UuidVariant> {
    if !is_valid_uuid(raw) {
        return None;
    }
    let nibble = raw.as_bytes().get(19).copied().and_then(decode_ascii_hex_nibble)?;
    let variant = if (nibble & 0b1000) == 0 {
        UuidVariant::Ncs
    } else if (nibble & 0b1100) == 0b1000 {
        UuidVariant::Rfc4122
    } else if (nibble & 0b1110) == 0b1100 {
        UuidVariant::Microsoft
    } else {
        UuidVariant::Future
    };
    Some(variant)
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

    #[test]
    fn uuid_version_and_variant_pure_queries_without_tightening_validation() {
        // Non-RFC4122 / nil / max UUIDs remain accepted by is_valid_uuid (upstream UUID_PATTERN).
        let nil_uuid = "00000000-0000-0000-0000-000000000000";
        let max_uuid = "ffffffff-ffff-ffff-ffff-ffffffffffff";
        let v7_rfc = "018f4b2a-9c3d-7abc-b123-456789abcdef";
        let v1_ms = "12345678-1234-1abc-Cdef-0123456789ab";
        let v0_future = "12345678-1234-0abc-Edef-0123456789ab";

        for id in [nil_uuid, max_uuid, v7_rfc, v1_ms, v0_future, LOWER_UUID, UPPER_UUID] {
            assert!(is_valid_uuid(id), "is_valid_uuid must stay permissive for {id}");
        }

        assert_eq!(uuid_version(LOWER_UUID), Some(4));
        assert_eq!(uuid_variant(LOWER_UUID), Some(UuidVariant::Rfc4122));
        assert_eq!(uuid_version(UPPER_UUID), Some(4));
        assert_eq!(uuid_variant(UPPER_UUID), Some(UuidVariant::Rfc4122));

        assert_eq!(uuid_version(nil_uuid), Some(0));
        assert_eq!(uuid_variant(nil_uuid), Some(UuidVariant::Ncs));
        assert_eq!(uuid_version(max_uuid), Some(0xF));
        assert_eq!(uuid_variant(max_uuid), Some(UuidVariant::Future));

        assert_eq!(uuid_version(v7_rfc), Some(7));
        assert_eq!(uuid_variant(v7_rfc), Some(UuidVariant::Rfc4122));
        assert_eq!(uuid_version(v1_ms), Some(1));
        assert_eq!(uuid_variant(v1_ms), Some(UuidVariant::Microsoft));
        assert_eq!(uuid_version(v0_future), Some(0));
        assert_eq!(uuid_variant(v0_future), Some(UuidVariant::Future));

        // Exhaustively verify all 16 hex digits for both version and variant nibbles (lower + upper).
        for (nibble, ch_lower, ch_upper) in [
            (0u8, '0', '0'),
            (1, '1', '1'),
            (2, '2', '2'),
            (3, '3', '3'),
            (4, '4', '4'),
            (5, '5', '5'),
            (6, '6', '6'),
            (7, '7', '7'),
            (8, '8', '8'),
            (9, '9', '9'),
            (10, 'a', 'A'),
            (11, 'b', 'B'),
            (12, 'c', 'C'),
            (13, 'd', 'D'),
            (14, 'e', 'E'),
            (15, 'f', 'F'),
        ] {
            let expected_variant = match nibble {
                0..=7 => UuidVariant::Ncs,
                8..=11 => UuidVariant::Rfc4122,
                12..=13 => UuidVariant::Microsoft,
                _ => UuidVariant::Future,
            };
            for ch in [ch_lower, ch_upper] {
                let s = format!("01234567-89ab-{ch}cde-{ch}f01-23456789abcd");
                assert!(is_valid_uuid(&s));
                assert_eq!(uuid_version(&s), Some(nibble));
                assert_eq!(uuid_variant(&s), Some(expected_variant));
            }
        }

        assert_eq!(UuidVariant::Ncs.as_str(), "ncs");
        assert_eq!(UuidVariant::Rfc4122.as_str(), "rfc4122");
        assert_eq!(UuidVariant::Microsoft.as_str(), "microsoft");
        assert_eq!(UuidVariant::Future.as_str(), "future");

        // Invalid / boundary inputs return None and never panic.
        let huge = "0".repeat(MAX_PERSISTED_INPUT_BYTES + 16);
        for bad in [
            "",
            "short",
            "01234567-89ab-4cde-8f01-23456789abc",
            "01234567-89ab-4cde-8f01-23456789abcde",
            "01234567-89ab-gcde-8f01-23456789abcd",
            "你好世界你好世界你好世界",
            huge.as_str(),
        ] {
            assert_eq!(uuid_version(bad), None);
            assert_eq!(uuid_variant(bad), None);
        }
    }
}
