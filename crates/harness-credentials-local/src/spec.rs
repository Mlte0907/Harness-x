//! Local credentials provider constants, spec resolution, and owner-only
//! permission-bit pure decisions.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:36-110`
//!   (`CREDENTIALS_FILENAME`, `Config`, `ResolvedSpec`, `resolveSpec`,
//!   `GROUP_OTHER_BITS`, `DOCUMENT_LOCK_WAIT_MS`, `assertOwnerOnly`)
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:132,703`
//!   (`DOCUMENT_VERSION`, `pollInterval`)

use std::fmt;
use std::str::FromStr;

use crate::{LocalCredentialsError, LocalCredentialsErrorCode};

/// Basename of the credentials document inside the harness home (`index.ts:37`).
pub const CREDENTIALS_FILENAME: &str = ".credentials.yaml";

/// The document layout version this build reads and writes (`index.ts:132`).
pub const DOCUMENT_VERSION: i64 = 1;

/// Permission bits outside the owner; a credentials document must have none (`index.ts:73`).
pub const GROUP_OTHER_BITS: u32 = 0o077;

/// Shared document writer lock wait timeout in milliseconds (`index.ts:80`).
pub const DOCUMENT_LOCK_WAIT_MS: u64 = 30_000;

/// Default watch flag (`index.ts:67`).
pub const DEFAULT_WATCH: bool = true;

/// Default watcher write-settle debounce window in milliseconds (`index.ts:68`).
pub const DEFAULT_DEBOUNCE_MS: u64 = 100;

/// Bar v2 byte cap on configured or resolved file paths.
pub const MAX_SPEC_PATH_BYTES: usize = 4_096;

/// Bar v2 upper bound on watcher debounce window (1 hour in milliseconds).
pub const MAX_DEBOUNCE_MS: u64 = 3_600_000;

/// Host OS permission model injected into [`check_owner_only`] (`index.ts:98`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformKind {
    /// POSIX platforms (`linux`, `darwin`, etc.) where mode bits `0o077` are enforced.
    Posix,
    /// Windows (`win32`) where POSIX mode-bit checks are skipped (`index.ts:98`).
    Win32,
}

impl PlatformKind {
    /// Both platform classes.
    pub const ALL: [Self; 2] = [Self::Posix, Self::Win32];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Posix => "posix",
            Self::Win32 => "win32",
        }
    }

    /// Parse exact wire string (`"posix"` or `"win32"`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "posix" => Some(Self::Posix),
            "win32" => Some(Self::Win32),
            _ => None,
        }
    }

    /// Map a Node-style `process.platform` string (`"win32"` -> [`Self::Win32`],
    /// any other non-empty bounded platform token -> [`Self::Posix`]).
    pub fn from_process_platform(platform: &str) -> Result<Self, LocalCredentialsError> {
        if platform.is_empty() || platform.len() > 64 {
            return Err(LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidSpec,
                "non-empty platform identifier <= 64 bytes",
                format!("platform_len={}", platform.len()),
                "harness-credentials-local::PlatformKind::from_process_platform (index.ts:98)",
            ));
        }
        if platform == "win32" {
            Ok(Self::Win32)
        } else {
            Ok(Self::Posix)
        }
    }
}

impl fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlatformKind {
    type Err = LocalCredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InvalidVocabulary,
                "one of posix, win32",
                format!("raw_len={}", s.len()),
                "harness-credentials-local::PlatformKind::from_str (index.ts:98)",
            )
        })
    }
}

/// Plugin config inputs (`index.ts:40-49`).
///
/// `Debug` redacts path fields to byte lengths only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LocalCredentialsConfig {
    /// Explicit credentials document path; wins over `dsh_home` when present.
    pub path: Option<String>,
    /// Explicit harness home used when `path` is omitted.
    pub dsh_home: Option<String>,
    /// Watch the document and hot-publish external edits; defaults to `true`.
    pub watch: Option<bool>,
    /// Watcher write-settle window in milliseconds; defaults to `100`.
    pub debounce_ms: Option<u64>,
}

impl fmt::Debug for LocalCredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalCredentialsConfig")
            .field("path_len", &self.path.as_ref().map(String::len))
            .field("dsh_home_len", &self.dsh_home.as_ref().map(String::len))
            .field("watch", &self.watch)
            .field("debounce_ms", &self.debounce_ms)
            .finish()
    }
}

/// Fully resolved local provider parameters (`index.ts:52-56`).
///
/// `Debug` redacts `filename` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedSpec {
    /// Lexically normalized POSIX document path.
    pub filename: String,
    /// Whether filesystem watching is enabled.
    pub watch: bool,
    /// Watcher write-settle window in milliseconds.
    pub debounce_ms: u64,
}

impl ResolvedSpec {
    /// Watcher poll interval matching `Math.max(1, Math.min(debounceMs, 10))`
    /// (`index.ts:703`).
    pub const fn poll_interval_ms(&self) -> u64 {
        let capped = if self.debounce_ms < 10 {
            self.debounce_ms
        } else {
            10
        };
        if capped < 1 {
            1
        } else {
            capped
        }
    }
}

impl fmt::Debug for ResolvedSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSpec")
            .field("filename_len", &self.filename.len())
            .field("watch", &self.watch)
            .field("debounce_ms", &self.debounce_ms)
            .finish()
    }
}

/// Pure POSIX lexical normalization of a path without reading process cwd or
/// touching the filesystem (Invariant #3).
fn normalize_posix_path(raw: &str) -> Result<String, LocalCredentialsError> {
    if raw.is_empty() {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InvalidSpec,
            "non-empty path",
            "path_len=0",
            "harness-credentials-local::resolve_spec (index.ts:64-69)",
        ));
    }
    if raw.len() > MAX_SPEC_PATH_BYTES {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("path length <= {MAX_SPEC_PATH_BYTES} bytes"),
            format!("path_len={}", raw.len()),
            "harness-credentials-local::resolve_spec (index.ts:64-69)",
        ));
    }
    if raw.bytes().any(|b| b == 0) {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InvalidSpec,
            "path without NUL bytes",
            format!("path_len={}", raw.len()),
            "harness-credentials-local::resolve_spec (index.ts:64-69)",
        ));
    }

    let is_abs = raw.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            if let Some(&top) = stack.last() {
                if top != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !is_abs {
                stack.push("..");
            }
        } else {
            stack.push(segment);
        }
    }

    let normalized = if is_abs {
        if stack.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else if stack.is_empty() {
        ".".to_string()
    } else {
        stack.join("/")
    };

    if normalized.len() > MAX_SPEC_PATH_BYTES {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("normalized path length <= {MAX_SPEC_PATH_BYTES} bytes"),
            format!("path_len={}", normalized.len()),
            "harness-credentials-local::resolve_spec (index.ts:64-69)",
        ));
    }
    Ok(normalized)
}

/// Pure decision mirroring `resolveSpec(config)` (`index.ts:64-70`):
/// - Explicit `config.path` wins over `config.dsh_home` and `injected_default_home`.
/// - Otherwise joins `<home>/.credentials.yaml` using pure POSIX path semantics
///   (never reads process environment or touches real FS).
/// - Defaults `watch = true` and `debounce_ms = 100`.
pub fn resolve_spec(
    config: &LocalCredentialsConfig,
    injected_default_home: Option<&str>,
) -> Result<ResolvedSpec, LocalCredentialsError> {
    let debounce_ms = config.debounce_ms.unwrap_or(DEFAULT_DEBOUNCE_MS);
    if debounce_ms > MAX_DEBOUNCE_MS {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::LimitExceeded,
            format!("debounce_ms <= {MAX_DEBOUNCE_MS}"),
            format!("debounce_ms={debounce_ms}"),
            "harness-credentials-local::resolve_spec (index.ts:68)",
        ));
    }

    let filename = if let Some(explicit) = config.path.as_deref() {
        normalize_posix_path(explicit)?
    } else {
        let home = config
            .dsh_home
            .as_deref()
            .or(injected_default_home)
            .ok_or_else(|| {
                LocalCredentialsError::new(
                    LocalCredentialsErrorCode::InvalidSpec,
                    "explicit config.path, config.dsh_home, or injected default home",
                    "no path or home provided",
                    "harness-credentials-local::resolve_spec (index.ts:66)",
                )
            })?;
        // Validate home before joining so NUL/empty/oversize home fails cleanly.
        let normalized_home = normalize_posix_path(home)?;
        let joined_len = normalized_home
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(CREDENTIALS_FILENAME.len()))
            .ok_or_else(|| {
                LocalCredentialsError::new(
                    LocalCredentialsErrorCode::InputTooLarge,
                    format!("joined path length <= {MAX_SPEC_PATH_BYTES} bytes"),
                    "path_len=overflow",
                    "harness-credentials-local::resolve_spec (index.ts:66)",
                )
            })?;
        if joined_len > MAX_SPEC_PATH_BYTES {
            return Err(LocalCredentialsError::new(
                LocalCredentialsErrorCode::InputTooLarge,
                format!("joined path length <= {MAX_SPEC_PATH_BYTES} bytes"),
                format!("path_len={joined_len}"),
                "harness-credentials-local::resolve_spec (index.ts:66)",
            ));
        }
        let joined = if normalized_home == "/" {
            format!("/{CREDENTIALS_FILENAME}")
        } else {
            format!("{normalized_home}/{CREDENTIALS_FILENAME}")
        };
        normalize_posix_path(&joined)?
    };

    Ok(ResolvedSpec {
        filename,
        watch: config.watch.unwrap_or(DEFAULT_WATCH),
        debounce_ms,
    })
}

/// Pure owner-only permission-bit decision mirroring `assertOwnerOnly`
/// (`index.ts:89-109`):
/// - On [`PlatformKind::Win32`], returns `Ok(())` (POSIX mode bits do not apply).
/// - On [`PlatformKind::Posix`], rejects whenever `(mode & GROUP_OTHER_BITS) != 0`.
/// - Error reports ONLY the octal permission bits `(mode & 0o777)` and never
///   includes any filesystem path.
pub fn check_owner_only(mode: u32, platform: PlatformKind) -> Result<(), LocalCredentialsError> {
    if platform == PlatformKind::Win32 {
        return Ok(());
    }
    if (mode & GROUP_OTHER_BITS) == 0 {
        return Ok(());
    }
    let perm_bits = mode & 0o777;
    Err(LocalCredentialsError::new(
        LocalCredentialsErrorCode::InsecureFilePermissions,
        "owner-only POSIX mode (mode & 0o077 == 0, e.g. 0600)",
        format!("mode={perm_bits:o}"),
        "harness-credentials-local::check_owner_only (index.ts:98-107)",
    ))
}
