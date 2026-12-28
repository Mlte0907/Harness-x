//! Structured errors for `harness-extensions` (AGENTS.md §6) and `InspectError`
//! (`upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-registry.ts:18-49`).

use std::fmt;

/// Structured extension error following AGENTS.md §6 (`code` + `expected` + `found` +
/// `location` + `fix_hint`). Plugin source code (`host_code` / `client_code`) must NEVER be
/// interpolated into any field of this error.
///
/// Provenance: `AGENTS.md` §6 (`own-design`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionsError {
    /// Stable machine-readable error code.
    pub code: &'static str,
    /// What valid input or state was expected.
    pub expected: String,
    /// What invalid input or state was encountered (never contains source code).
    pub found: String,
    /// Crate/module/function location with upstream reference.
    pub location: &'static str,
    /// Actionable remediation hint for callers/agents.
    pub fix_hint: &'static str,
}

impl ExtensionsError {
    /// Construct a five-field structured error.
    pub fn new(
        code: &'static str,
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
        }
    }
}

impl fmt::Display for ExtensionsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: expected {}, found {} at {} ({})",
            self.code, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for ExtensionsError {}

/// All 8 upstream `InspectError` codes
/// (`upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-registry.ts:28-37`).
pub const INSPECT_ERROR_CODES: [&str; 8] = [
    "INSPECT_PROVIDER_NOT_FOUND",
    "INSPECT_METHOD_NOT_FOUND",
    "INSPECT_TARGET_NOT_FOUND",
    "INSPECT_INVALID_INPUT",
    "INSPECT_INVALID_OUTPUT",
    "INSPECT_CLIENT_UNAVAILABLE",
    "INSPECT_TIMEOUT",
    "INSPECT_FAILED",
];

/// Closed enum of the 8 `InspectError` codes
/// (`upstream/dsh/packages/extensions/cordis-host-runner/src/inspect-registry.ts:28-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InspectErrorCode {
    /// No provider with the requested id is registered on the platform.
    InspectProviderNotFound,
    /// The provider declares no method with the requested name.
    InspectMethodNotFound,
    /// The query names a target (such as a Loader entry) that the provider does not have.
    InspectTargetNotFound,
    /// The input violates the method's input schema or size cap.
    InspectInvalidInput,
    /// The provider returned a non-JSON value or a value outside its output schema.
    InspectInvalidOutput,
    /// No Harness page is connected to answer a Client query, or the registry was disposed.
    InspectClientUnavailable,
    /// No valid Client response arrived within the query timeout.
    InspectTimeout,
    /// A Host provider failed without its own error code, or internal inspect cap was exceeded.
    InspectFailed,
}

impl InspectErrorCode {
    /// Upstream wire string representation (`inspect-registry.ts:28-37`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InspectProviderNotFound => "INSPECT_PROVIDER_NOT_FOUND",
            Self::InspectMethodNotFound => "INSPECT_METHOD_NOT_FOUND",
            Self::InspectTargetNotFound => "INSPECT_TARGET_NOT_FOUND",
            Self::InspectInvalidInput => "INSPECT_INVALID_INPUT",
            Self::InspectInvalidOutput => "INSPECT_INVALID_OUTPUT",
            Self::InspectClientUnavailable => "INSPECT_CLIENT_UNAVAILABLE",
            Self::InspectTimeout => "INSPECT_TIMEOUT",
            Self::InspectFailed => "INSPECT_FAILED",
        }
    }
}

impl fmt::Display for InspectErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed Cordis inspect query failure carrying both upstream `(code, message)` and AGENTS.md §6
/// structured diagnostics (`inspect-registry.ts:43-50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectError {
    /// Upstream `InspectErrorCode`.
    pub code: InspectErrorCode,
    /// Human/agent-facing upstream-aligned diagnostic message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed invalid state/input.
    pub found: String,
    /// Module/function location with upstream provenance.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl InspectError {
    /// Construct a structured `InspectError`.
    pub fn new(
        code: InspectErrorCode,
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

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {} (expected {}, found {} at {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for InspectError {}
