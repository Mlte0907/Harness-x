//! Host operating-system admission for optional bundle layers (`assert_bundle_platform`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:1-35`
//!     (`NODE_PLATFORMS`, `UnsupportedBundlePlatformError`, `assertBundlePlatform`)

use harness_types::JsonValue;

use crate::error::{AppBootError, AppBootErrorCode, UnsupportedBundlePlatformError};
use crate::host_environment::{is_wsl_for_platform, HostEnvironmentFacts};

/// Exact 11 Node.js `process.platform` values accepted by `dsh.bundle.platforms`
/// (`upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:4-6`).
pub const NODE_PLATFORMS: [&str; 11] = [
    "aix", "android", "darwin", "freebsd", "haiku", "linux", "openbsd", "sunos", "win32", "cygwin",
    "netbsd",
];

/// Bar v2 cap on the number of entries in `dsh.bundle.platforms`.
pub const MAX_BUNDLE_PLATFORMS: usize = 64;

/// Bar v2 cap on UTF-8 byte length of the Host `platform` argument.
pub const MAX_PLATFORM_BYTES: usize = 64;

/// Canonical upstream rejection text for malformed `dsh.bundle.platforms`
/// (`upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:30`).
pub const INVALID_BUNDLE_PLATFORMS_MESSAGE: &str =
    "dsh.bundle.platforms must be a nonempty list of Node platform names or wsl";

/// Return `true` iff `value` is one of the 11 [`NODE_PLATFORMS`] entries.
pub fn is_node_platform(value: &str) -> bool {
    NODE_PLATFORMS.contains(&value)
}

fn is_valid_bundle_platform_entry(value: &str) -> bool {
    value == "wsl" || is_node_platform(value)
}

fn validate_host_platform(platform: &str, location: &'static str) -> Result<(), AppBootError> {
    if platform.len() > MAX_PLATFORM_BYTES {
        return Err(AppBootError::input_too_large(
            "platform",
            platform.len(),
            MAX_PLATFORM_BYTES,
            "bytes",
            location,
        ));
    }
    if platform.as_bytes().contains(&0) {
        return Err(AppBootError::contains_nul("platform", location));
    }
    Ok(())
}

fn invalid_bundle_platforms(found: impl Into<String>, location: &'static str) -> AppBootError {
    AppBootError::new(
        AppBootErrorCode::InvalidBundlePlatforms,
        INVALID_BUNDLE_PLATFORMS_MESSAGE,
        "non-empty list of NODE_PLATFORMS entries or \"wsl\"",
        found,
        location,
    )
}

/// Validate `dsh.bundle.platforms` and reject an unsupported Host before selecting or composing a
/// bundle (`upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:27-35`).
///
/// - `platforms: None` allows every Host platform (mirroring `platforms === undefined`).
/// - Empty list or any entry outside [`NODE_PLATFORMS`] and `"wsl"` fails with
///   [`AppBootErrorCode::InvalidBundlePlatforms`].
/// - If `platform` is not listed and not admitted by `"wsl"` + [`crate::is_wsl`] (using `platform`
///   together with `facts.env` and `facts.os_release`), fails with
///   [`AppBootErrorCode::UnsupportedBundlePlatform`] carrying [`UnsupportedBundlePlatformError`].
pub fn assert_bundle_platform(
    platforms: Option<&[String]>,
    platform: &str,
    facts: &HostEnvironmentFacts,
) -> Result<(), AppBootError> {
    const LOC: &str =
        "harness-app-boot::bundle_platform::assert_bundle_platform (upstream: packages/boot/app-boot/src/bundle-platform.ts:27-35)";

    validate_host_platform(platform, LOC)?;
    let Some(list) = platforms else {
        return Ok(());
    };
    if list.len() > MAX_BUNDLE_PLATFORMS {
        return Err(AppBootError::input_too_large(
            "platforms",
            list.len(),
            MAX_BUNDLE_PLATFORMS,
            "entries",
            LOC,
        ));
    }
    if list.is_empty() {
        return Err(invalid_bundle_platforms("empty platforms list", LOC));
    }
    for (idx, entry) in list.iter().enumerate() {
        if entry.as_bytes().contains(&0) {
            return Err(AppBootError::contains_nul("platforms", LOC));
        }
        if !is_valid_bundle_platform_entry(entry) {
            return Err(invalid_bundle_platforms(
                format!(
                    "unrecognized platform entry at index {idx} ({} bytes)",
                    entry.len()
                ),
                LOC,
            ));
        }
    }

    let direct_match = list.iter().any(|entry| entry == platform);
    let wsl_match = list.iter().any(|entry| entry == "wsl") && is_wsl_for_platform(platform, facts);
    if !direct_match && !wsl_match {
        return Err(AppBootError::unsupported_platform(
            UnsupportedBundlePlatformError::new(list.to_vec(), platform),
            LOC,
        ));
    }
    Ok(())
}

/// Validate raw JSON `dsh.bundle.platforms` metadata (`platforms: unknown` in
/// `upstream/dsh/packages/boot/app-boot/src/bundle-platform.ts:27-35`).
///
/// Mirrors JS handling of non-array values (`null`, `bool`, `string`, `object`, numbers) and
/// mixed-type arrays (`[1]`, `["darwin", false]`) before delegating to [`assert_bundle_platform`].
pub fn assert_bundle_platform_json(
    platforms: Option<&JsonValue>,
    platform: &str,
    facts: &HostEnvironmentFacts,
) -> Result<(), AppBootError> {
    const LOC: &str =
        "harness-app-boot::bundle_platform::assert_bundle_platform_json (upstream: packages/boot/app-boot/src/bundle-platform.ts:27-35)";

    validate_host_platform(platform, LOC)?;
    let Some(raw) = platforms else {
        return Ok(());
    };
    let Some(items) = raw.as_array() else {
        return Err(invalid_bundle_platforms(
            format!("non-array JSON value ({})", json_kind_label(raw)),
            LOC,
        ));
    };
    if items.len() > MAX_BUNDLE_PLATFORMS {
        return Err(AppBootError::input_too_large(
            "platforms",
            items.len(),
            MAX_BUNDLE_PLATFORMS,
            "entries",
            LOC,
        ));
    }
    let mut strings = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(text) = item.as_str() else {
            return Err(invalid_bundle_platforms(
                format!(
                    "non-string element at index {idx} ({})",
                    json_kind_label(item)
                ),
                LOC,
            ));
        };
        strings.push(text.to_string());
    }
    assert_bundle_platform(Some(&strings), platform, facts)
}

const fn json_kind_label(value: &JsonValue) -> &'static str {
    match value {
        JsonValue::Null => "null",
        JsonValue::Bool(_) => "bool",
        JsonValue::Int(_) | JsonValue::Float(_) => "number",
        JsonValue::String(_) => "string",
        JsonValue::Array(_) => "array",
        JsonValue::Object(_) => "object",
    }
}
