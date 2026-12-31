//! `harness-app-boot` — Pure-`std` app-boot preflight slice: bundle host-platform admission
//! (`assert_bundle_platform`), pure WSL classification (`is_wsl` / `HostEnvironmentFacts`), and
//! Include path-to-filename resolution (`include_filename`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:1-35`
//!     (`NODE_PLATFORMS` 11 Node platform names, `UnsupportedBundlePlatformError`,
//!     `assertBundlePlatform`)
//!   - `upstream/dsh/packages/boot/app-boot/src/include-filename.ts:1-21`
//!     (`DRIVE_LETTER`, `includeFilename` win32 drive-letter branch vs URL resolution against
//!     `baseUrl` + `file:`-only `fileURLToPath`)
//!   - `upstream/dsh/packages/util/native-command/src/host-environment.ts:1-21`
//!     (`HostEnvironmentFacts`, `isWsl`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (pure logic declares `APP_BOOT_DECLARED_CAPS = []` / `declared_caps() -> vec![]`; zero new
//!     third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3
//!     (zero ambient `std::env`, `process.platform`, `os.release()`, or `/proc` reads; all host
//!     facts and platform strings are explicitly injected)
//!   - `upstream/blood-guide/style.txt:36-46`
//!     (closed enum [`AppBootErrorCode`] and explicit structured [`UnsupportedBundlePlatformError`])
//!   - `upstream/blood-guide/traps.txt:19-28` & `AGENTS.md` §6
//!     (Bar v2 length/segment/count bounds, checked arithmetic, zero production
//!     `unwrap`/`expect`/`panic`, redacted `Debug` with zero env value or raw URL secret echo,
//!     structured five-field errors convertible to [`harness_types::HarnessError`])
//! - **Known differences** (`docs/tasks/M2-batch55.yaml` M2-106):
//!   - **No ambient host defaults**: upstream `isWsl(facts = {})` falls back to
//!     `process.platform`, `process.env`, and `os.release()`, and `includeFilename` defaults
//!     `platform` to `process.platform`. Under Invariant #3 (Zero Ambient Side Effects),
//!     [`is_wsl`] never reads ambient process state (omitted `platform` returns `false`; omitted
//!     `env` / `os_release` contribute no WSL markers), and [`include_filename`] requires an
//!     explicit `platform` parameter.
//!   - **Fail-closed NUL rejection**: Node's `fileURLToPath` / `pathToFileURL` permits literal
//!     `\0` and `%00` in resolved filenames; [`include_filename`] and [`assert_bundle_platform`]
//!     reject NUL bytes (including percent-decoded `%00`) fail-closed with
//!     [`AppBootErrorCode::ContainsNul`] for Bar v2 / OS path safety.
//!   - **Win32 drive root normalization**: Node's `pathToFileURL("C:/", { windows: true })`
//!     followed by `fileURLToPath` emits `"C:\\\\"` due to a Node trailing-slash quirk;
//!     [`include_filename`] normalizes bare Windows drive roots (`"C:/"`, `"C:\\"`) cleanly to
//!     `"C:\\"`.
//!   - **Pure-`std` URL subset for `file:` hosts**: [`include_filename`] implements WHATWG
//!     `file:` relative resolution, percent-decoding, dot-segment normalization, Windows drive
//!     preservation, and ASCII UNC hosts (`file://server/share/...`) without third-party crates;
//!     non-ASCII IDNA/punycode conversion for UNC hostnames and IPv6 literal `file:` hosts are
//!     rejected fail-closed with [`AppBootErrorCode::InvalidIncludePath`] /
//!     [`AppBootErrorCode::InvalidBaseUrl`].
//!   - **Bar v2 input bounds**: platform names (`<= MAX_PLATFORM_BYTES`), bundle platform lists
//!     (`<= MAX_BUNDLE_PLATFORMS`), include paths (`<= MAX_INCLUDE_PATH_BYTES`), base URLs
//!     (`<= MAX_BASE_URL_BYTES`), and path segments (`<= MAX_INCLUDE_SEGMENTS`) are bounded
//!     fail-closed.

#![forbid(unsafe_code)]

pub mod bundle_platform;
pub mod error;
pub mod host_environment;
pub mod include_filename;

use harness_caps::Cap;

pub use bundle_platform::{
    assert_bundle_platform, assert_bundle_platform_json, is_node_platform,
    INVALID_BUNDLE_PLATFORMS_MESSAGE, MAX_BUNDLE_PLATFORMS, MAX_PLATFORM_BYTES, NODE_PLATFORMS,
};
pub use error::{AppBootError, AppBootErrorCode, UnsupportedBundlePlatformError};
pub use host_environment::{is_wsl, HostEnvironmentFacts};
pub use include_filename::{
    include_filename, MAX_BASE_URL_BYTES, MAX_INCLUDE_PATH_BYTES, MAX_INCLUDE_SEGMENTS,
};

/// Static zero-capability declaration for pure-logic `harness-app-boot` (Invariant #2).
pub const APP_BOOT_DECLARED_CAPS: [Cap; 0] = [];

/// Zero host capabilities: pure preflight logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests;
