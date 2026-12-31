//! Pure host-environment facts and WSL classification (`is_wsl`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/native-command/src/host-environment.ts:1-21`
//!     (`HostEnvironmentFacts`, `isWsl`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (zero ambient `process.platform`, `process.env`, `os.release()`, or `/proc` reads; every
//!     fact is caller-injected)
//!   - `Debug` redacts `env` values (reporting only sorted key names) and `os_release` length so
//!     arbitrary host environment variables never leak into diagnostics.

use std::collections::BTreeMap;
use std::fmt;

/// Injectable process and kernel facts matching DSH `HostEnvironmentFacts`
/// (`upstream/dsh/packages/util/native-command/src/host-environment.ts:5-9`).
///
/// Under Invariant #3 (Zero Ambient Side Effects), omitted fields never read ambient
/// `std::env`, `process.platform`, or kernel release files.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HostEnvironmentFacts {
    /// Host operating system name (Node `process.platform` string, e.g. `"linux"`, `"win32"`).
    pub platform: Option<String>,
    /// Injected process environment map; [`is_wsl`] inspects `WSL_DISTRO_NAME` and `WSL_INTEROP`.
    pub env: BTreeMap<String, String>,
    /// Injected kernel release string (Node `os.release()`, e.g. `"6.6.87.2-microsoft-standard-WSL2"`).
    pub os_release: Option<String>,
}

impl HostEnvironmentFacts {
    /// Construct empty [`HostEnvironmentFacts`] with no platform, env entries, or kernel release.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a copy with `platform` set.
    pub fn with_platform(mut self, platform: impl Into<String>) -> Self {
        self.platform = Some(platform.into());
        self
    }

    /// Return a copy with `env` replaced by the given map.
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }

    /// Return a copy with one injected environment variable inserted.
    pub fn with_env_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    /// Return a copy with `os_release` set.
    pub fn with_os_release(mut self, os_release: impl Into<String>) -> Self {
        self.os_release = Some(os_release.into());
        self
    }
}

impl fmt::Debug for HostEnvironmentFacts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        f.debug_struct("HostEnvironmentFacts")
            .field("platform", &self.platform)
            .field("env_keys", &env_keys)
            .field("os_release_len", &self.os_release.as_ref().map(String::len))
            .finish()
    }
}

/// Identify a Linux process running under Windows Subsystem for Linux using only caller-injected
/// [`HostEnvironmentFacts`] (`upstream/dsh/packages/util/native-command/src/host-environment.ts:16-21`).
///
/// Returns `true` iff `facts.platform == Some("linux")` AND any of:
/// - `facts.env["WSL_DISTRO_NAME"]` is non-empty,
/// - `facts.env["WSL_INTEROP"]` is non-empty, or
/// - `facts.os_release` contains `"microsoft"` (ASCII case-insensitive).
pub fn is_wsl(facts: &HostEnvironmentFacts) -> bool {
    match facts.platform.as_deref() {
        Some(platform) => is_wsl_for_platform(platform, facts),
        None => false,
    }
}

/// Evaluate [`is_wsl`] with `platform` overriding `facts.platform`, mirroring upstream
/// `isWsl({ ...facts, platform })` in `bundle-platform.ts:32`.
pub(crate) fn is_wsl_for_platform(platform: &str, facts: &HostEnvironmentFacts) -> bool {
    if platform != "linux" {
        return false;
    }
    if has_nonempty_env(&facts.env, "WSL_DISTRO_NAME")
        || has_nonempty_env(&facts.env, "WSL_INTEROP")
    {
        return true;
    }
    facts
        .os_release
        .as_deref()
        .is_some_and(contains_microsoft_ascii_case_insensitive)
}

fn has_nonempty_env(env: &BTreeMap<String, String>, key: &str) -> bool {
    env.get(key).is_some_and(|value| !value.is_empty())
}

fn contains_microsoft_ascii_case_insensitive(text: &str) -> bool {
    // ASCII bytes never occur inside UTF-8 multi-byte sequences, and no non-ASCII Unicode
    // scalar lowercases to an ASCII letter in "microsoft", so a zero-allocation byte window
    // scan matches JS `osRelease.toLowerCase().includes('microsoft')`.
    const NEEDLE: &[u8; 9] = b"microsoft";
    text.as_bytes()
        .windows(NEEDLE.len())
        .any(|window| window.eq_ignore_ascii_case(NEEDLE))
}
