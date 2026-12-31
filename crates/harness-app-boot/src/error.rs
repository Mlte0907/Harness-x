//! Structured machine-readable errors for `harness-app-boot`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:8-35`
//!     (`UnsupportedBundlePlatformError`, malformed `dsh.bundle.platforms` rejection)
//!   - `upstream/dsh/packages/boot/app-boot/src/include-filename.ts:15-21`
//!     (invalid base URL, non-`file:` scheme, and invalid `file:` URL path/host rejections)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-75`, `upstream/blood-guide/traps.txt:19-28`,
//!     and `AGENTS.md` §6 (structured five-field errors convertible to [`HarnessError`]; never
//!     embed raw env values or arbitrary URL userinfo/query payloads in diagnostics).

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Closed machine-routable error code enum for `harness-app-boot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppBootErrorCode {
    /// `dsh.bundle.platforms` was empty, not a list of strings, or contained an unrecognized
    /// platform name (`bundle-platform.ts:28-31`).
    InvalidBundlePlatforms,
    /// Valid `dsh.bundle.platforms` declaration excluded the running Host OS
    /// (`bundle-platform.ts:8-18,32-34`).
    UnsupportedBundlePlatform,
    /// Include `baseUrl` was not a valid URL (`include-filename.ts:20`).
    InvalidBaseUrl,
    /// Resolved Include URL had a scheme other than `file:` (`include-filename.ts:20`).
    UnsupportedIncludeScheme,
    /// Include `path` or resolved `file:` URL could not be converted to a host filename
    /// (malformed percent-encoding, invalid UTF-8, forbidden encoded separator, disallowed
    /// non-localhost POSIX host, or non-absolute Windows `file:` path).
    InvalidIncludePath,
    /// Input exceeded a Bar v2 byte or segment/count cap.
    InputTooLarge,
    /// Input or decoded path contained a NUL byte (`\0`).
    ContainsNul,
}

impl AppBootErrorCode {
    /// Stable uppercase wire identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidBundlePlatforms => "INVALID_BUNDLE_PLATFORMS",
            Self::UnsupportedBundlePlatform => "UNSUPPORTED_BUNDLE_PLATFORM",
            Self::InvalidBaseUrl => "INVALID_BASE_URL",
            Self::UnsupportedIncludeScheme => "UNSUPPORTED_INCLUDE_SCHEME",
            Self::InvalidIncludePath => "INVALID_INCLUDE_PATH",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::ContainsNul => "CONTAINS_NUL",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_BUNDLE_PLATFORMS" => Some(Self::InvalidBundlePlatforms),
            "UNSUPPORTED_BUNDLE_PLATFORM" => Some(Self::UnsupportedBundlePlatform),
            "INVALID_BASE_URL" => Some(Self::InvalidBaseUrl),
            "UNSUPPORTED_INCLUDE_SCHEME" => Some(Self::UnsupportedIncludeScheme),
            "INVALID_INCLUDE_PATH" => Some(Self::InvalidIncludePath),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "CONTAINS_NUL" => Some(Self::ContainsNul),
            _ => None,
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::InvalidBundlePlatforms
            | Self::InvalidBaseUrl
            | Self::UnsupportedIncludeScheme
            | Self::InputTooLarge
            | Self::ContainsNul => ErrorCode::InvalidInput,
            Self::InvalidIncludePath => ErrorCode::InvalidPath,
            Self::UnsupportedBundlePlatform => ErrorCode::InvalidState,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::InvalidBundlePlatforms => {
                "set dsh.bundle.platforms to a non-empty list of NODE_PLATFORMS entries or \"wsl\""
            }
            Self::UnsupportedBundlePlatform => {
                "select a bundle whose dsh.bundle.platforms includes the Host platform (or \"wsl\" under WSL)"
            }
            Self::InvalidBaseUrl => "supply a valid absolute base URL (e.g. file:///app/cordis.yml)",
            Self::UnsupportedIncludeScheme => {
                "resolve Include paths only to file: URLs (or use a win32 drive-letter path on win32)"
            }
            Self::InvalidIncludePath => {
                "supply a valid relative path or file: URL with valid UTF-8 percent-escapes, allowed host, and absolute path"
            }
            Self::InputTooLarge => "bound app-boot inputs within the documented Bar v2 caps",
            Self::ContainsNul => "remove literal or percent-encoded NUL bytes from app-boot inputs",
        }
    }
}

impl fmt::Display for AppBootErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured payload mirroring DSH `UnsupportedBundlePlatformError`
/// (`upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:8-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedBundlePlatformError {
    /// Node platform names or `"wsl"` declared by the bundle.
    pub platforms: Vec<String>,
    /// Operating system of the DSH Host.
    pub platform: String,
}

impl UnsupportedBundlePlatformError {
    /// Construct a new [`UnsupportedBundlePlatformError`].
    pub fn new(platforms: Vec<String>, platform: impl Into<String>) -> Self {
        Self {
            platforms,
            platform: platform.into(),
        }
    }

    /// Render the canonical upstream diagnostic message (`bundle-platform.ts:14`).
    pub fn message(&self) -> String {
        format!(
            "Bundle supports Host platforms {}; the DSH Host is running {}",
            self.platforms.join(", "),
            self.platform
        )
    }
}

impl fmt::Display for UnsupportedBundlePlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for UnsupportedBundlePlatformError {}

/// Structured five-field error (`AGENTS.md` §6) for `harness-app-boot`.
///
/// Never embeds raw env values or arbitrary URL query/userinfo payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct AppBootError {
    /// Machine-routable failure class.
    pub code: AppBootErrorCode,
    /// Human/machine summary message aligned with upstream wording where applicable.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed redacted failure summary.
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
    /// Typed details when `code == AppBootErrorCode::UnsupportedBundlePlatform`.
    pub unsupported_bundle_platform: Option<UnsupportedBundlePlatformError>,
}

impl AppBootError {
    pub(crate) fn new(
        code: AppBootErrorCode,
        message: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
            unsupported_bundle_platform: None,
        }
    }

    pub(crate) fn unsupported_platform(
        details: UnsupportedBundlePlatformError,
        location: &'static str,
    ) -> Self {
        let message = details.message();
        let expected = format!("host platform in [{}]", details.platforms.join(", "));
        let found = format!("host platform '{}'", details.platform);
        Self {
            code: AppBootErrorCode::UnsupportedBundlePlatform,
            message,
            expected,
            found,
            location,
            fix_hint: AppBootErrorCode::UnsupportedBundlePlatform.fix_hint(),
            unsupported_bundle_platform: Some(details),
        }
    }

    pub(crate) fn input_too_large(
        field: &str,
        found_len: usize,
        cap: usize,
        unit: &str,
        location: &'static str,
    ) -> Self {
        Self::new(
            AppBootErrorCode::InputTooLarge,
            format!("`{field}` exceeded Bar v2 cap ({found_len} > {cap} {unit})"),
            format!("`{field}` <= {cap} {unit}"),
            format!("`{field}` = {found_len} {unit}"),
            location,
        )
    }

    pub(crate) fn contains_nul(field: &str, location: &'static str) -> Self {
        Self::new(
            AppBootErrorCode::ContainsNul,
            format!("`{field}` must not contain NUL bytes"),
            format!("`{field}` without NUL bytes"),
            format!("`{field}` contained NUL byte"),
            location,
        )
    }

    /// Borrow structured [`UnsupportedBundlePlatformError`] details if present.
    pub fn unsupported_bundle_platform(&self) -> Option<&UnsupportedBundlePlatformError> {
        self.unsupported_bundle_platform.as_ref()
    }

    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.harness_error_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for AppBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppBootError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field(
                "unsupported_bundle_platform",
                &self.unsupported_bundle_platform,
            )
            .finish()
    }
}

impl fmt::Display for AppBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected {}, found {}; at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for AppBootError {}
