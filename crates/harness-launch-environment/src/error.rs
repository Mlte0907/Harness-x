//! Structured machine-readable errors and redacted bootstrap-rejection reports
//! for `harness-launch-environment`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:138-246`
//!     (bootstrap-only variable rejection diagnostics, home-layer route &
//!     exact-spelling remediation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed discriminant enums)
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6 (structured
//!     five-field errors convertible to [`HarnessError`]; secret values and raw
//!     paths never enter `Debug`, `Display`, or error fields)

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

use crate::snapshot::LaunchEnvironmentSource;

/// Closed machine-routable error codes for `harness-launch-environment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaunchEnvironmentErrorCode {
    /// Unrecognized vocabulary token, empty/NUL variable name, or NUL byte in input/value.
    InvalidInput,
    /// Invalid layer specification (e.g., `process` layer with a file path, or `.env` parsed as `process`).
    InvalidLayer,
    /// Raw `.env` text, variable name, value, or path exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Layer count, entry count, or total stored byte count exceeded a Bar v2 cap.
    LimitExceeded,
    /// One or more `.env` entries attempted to set a bootstrap-only variable (`app-boot/src/index.ts:228-246`).
    BootstrapVariableRejected,
}

impl LaunchEnvironmentErrorCode {
    /// All variants in declaration order.
    pub const ALL: [Self; 5] = [
        Self::InvalidInput,
        Self::InvalidLayer,
        Self::InputTooLarge,
        Self::LimitExceeded,
        Self::BootstrapVariableRejected,
    ];

    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidLayer => "INVALID_LAYER",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
            Self::BootstrapVariableRejected => "BOOTSTRAP_VARIABLE_REJECTED",
        }
    }

    /// Parse one wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_INPUT" => Some(Self::InvalidInput),
            "INVALID_LAYER" => Some(Self::InvalidLayer),
            "INPUT_TOO_LARGE" => Some(Self::InputTooLarge),
            "LIMIT_EXCEEDED" => Some(Self::LimitExceeded),
            "BOOTSTRAP_VARIABLE_REJECTED" => Some(Self::BootstrapVariableRejected),
            _ => None,
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::BootstrapVariableRejected => ErrorCode::CapabilityDenied,
            Self::InvalidInput
            | Self::InvalidLayer
            | Self::InputTooLarge
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }
}

impl fmt::Display for LaunchEnvironmentErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a `.env` variable name was rejected by the bootstrap-only guard
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:165-246`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BootstrapRejectionReason {
    /// Always reserved for the launching process environment (including CA/TLS,
    /// `DSH_*`, `XDG_*`, `PATH`, interpreter hooks, VCS hooks).
    AlwaysBootstrapOnly,
    /// A home-layer route name (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`
    /// or exact `DEEPSEEK_BASE_URL`/`DEEPSEEK_SEARCH_BASE_URL`) was declared in a
    /// non-home `.env` (e.g. project `.env`).
    HomeLayerRouteDisallowedInProject,
    /// A DeepSeek endpoint name was written in non-canonical letter case
    /// (`app-boot/src/index.ts:171,238-239`); POSIX consumers look it up by exact
    /// uppercase spelling only.
    HomeLayerEndpointRequiresExactSpelling {
        /// Canonical exact uppercase spelling (`DEEPSEEK_BASE_URL` or `DEEPSEEK_SEARCH_BASE_URL`).
        canonical: &'static str,
    },
}

/// One rejected bootstrap-only variable entry (`app-boot/src/index.ts:228-246`).
///
/// Carries ONLY the rejected variable name, layer source, and rejection reason —
/// NEVER the variable's value and NEVER any raw filesystem path.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct RejectedBootstrapVar {
    /// Variable name as written in the `.env` file (never the value).
    pub name: String,
    /// Layer that attempted to declare the variable.
    pub source: LaunchEnvironmentSource,
    /// Categorized reason and remediation path.
    pub reason: BootstrapRejectionReason,
}

impl fmt::Debug for RejectedBootstrapVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RejectedBootstrapVar")
            .field("name", &self.name)
            .field("source", &self.source)
            .field("reason", &self.reason)
            .finish()
    }
}

impl fmt::Display for RejectedBootstrapVar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.reason {
            BootstrapRejectionReason::AlwaysBootstrapOnly => write!(
                f,
                "\"{}\" in {} is bootstrap-only; export it in the launching environment instead",
                self.name, self.source
            ),
            BootstrapRejectionReason::HomeLayerRouteDisallowedInProject => write!(
                f,
                "\"{}\" in {} is disallowed in a project .env; export it or place it in the Harness-home .env",
                self.name, self.source
            ),
            BootstrapRejectionReason::HomeLayerEndpointRequiresExactSpelling { canonical } => write!(
                f,
                "\"{}\" in {} must be spelled \"{canonical}\"; export it or place it in the Harness-home .env",
                self.name, self.source
            ),
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6) emitted by
/// `harness-launch-environment`.
///
/// Never embeds secret values, raw `.env` file contents, or raw filesystem paths.
/// When `code == LaunchEnvironmentErrorCode::BootstrapVariableRejected`,
/// [`Self::rejected`] lists only the rejected variable names and reasons.
#[derive(Clone, PartialEq, Eq)]
pub struct LaunchEnvironmentError {
    /// Machine-routable failure class.
    pub code: LaunchEnvironmentErrorCode,
    /// Expected precondition or invariant.
    pub expected: String,
    /// Observed redacted failure summary (lengths, counts, or rejected bootstrap names only).
    pub found: String,
    /// Module/function and DSH upstream provenance.
    pub location: &'static str,
    /// Actionable remediation hint.
    pub fix_hint: &'static str,
    /// Rejected bootstrap-only variables when `code == BootstrapVariableRejected` (names only, never values).
    pub rejected: Vec<RejectedBootstrapVar>,
}

impl LaunchEnvironmentError {
    /// Construct a structured [`LaunchEnvironmentError`] with an empty `rejected` list.
    pub fn new(
        code: LaunchEnvironmentErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint,
            rejected: Vec::new(),
        }
    }

    /// Construct a [`LaunchEnvironmentErrorCode::BootstrapVariableRejected`]
    /// error reporting ONLY rejected variable names (never values).
    pub fn bootstrap_rejected(
        rejected: Vec<RejectedBootstrapVar>,
        location: &'static str,
    ) -> Self {
        let names: Vec<&str> = rejected.iter().map(|r| r.name.as_str()).collect();
        let fix_hint = match rejected.first().map(|r| r.reason) {
            Some(BootstrapRejectionReason::HomeLayerRouteDisallowedInProject) => {
                "export the variable in the launching environment or place it in the Harness-home .env"
            }
            Some(BootstrapRejectionReason::HomeLayerEndpointRequiresExactSpelling { .. }) => {
                "use the exact uppercase DeepSeek endpoint variable name and export it or place it in the Harness-home .env"
            }
            _ => "export bootstrap-only variables in the launching environment instead of placing them in a .env file",
        };
        Self {
            code: LaunchEnvironmentErrorCode::BootstrapVariableRejected,
            expected: "only non-bootstrap variables (or allowed home-layer routes in Harness-home .env)"
                .to_string(),
            found: format!("rejected_names=[{}]", names.join(", ")),
            location,
            fix_hint,
            rejected,
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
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

impl fmt::Debug for LaunchEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LaunchEnvironmentError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field("rejected_count", &self.rejected.len())
            .finish()
    }
}

impl fmt::Display for LaunchEnvironmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for LaunchEnvironmentError {}

impl From<LaunchEnvironmentError> for HarnessError {
    fn from(value: LaunchEnvironmentError) -> Self {
        value.into_harness_error()
    }
}
