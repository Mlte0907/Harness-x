//! `harness-launch-environment` — Immutable three-layer launch-time environment
//! snapshot (`process` > `project-env` > `user-env`), `.env` text parser,
//! bootstrap-only variable rejection guard, Cordis context slot helper, and SSH
//! launch detection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/util/launch-environment/src/index.ts:14-127`
//!     (`LaunchEnvironmentSource`, `SOURCE_ORDER`, `LaunchEnvironmentEntry`,
//!     `LaunchEnvironmentSnapshot`, `lookupKey`, `LaunchEnvironmentLayerInput`,
//!     `createLaunchEnvironmentSnapshot`, `DSH_LAUNCH_ENVIRONMENT_KEY`,
//!     `launchEnvironmentOf`, `launchedThroughSsh`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:138-284`
//!     (`BOOTSTRAP_NAMES`, `BOOTSTRAP_PREFIXES`, `HOME_LAYER_PROXY_NAMES`,
//!     `HOME_LAYER_ENDPOINT_NAMES`, `isHomeLayerRouteName`, `isBootstrapOnly`,
//!     `readEnvLayer` bootstrap guard, `loadLayeredEnv` layer assembly)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`; zero new third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure-`std`: zero
//!     ambient `std::env`, `cwd`, `home`, or `process.platform` reads; process
//!     values, `.env` texts/paths, `is_home`, and [`LaunchPlatform`] are
//!     explicitly injected by the caller)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed enums,
//!     Bar v2 byte/entry/layer caps, checked arithmetic, zero `unwrap`/`expect`/
//!     `panic`/`unsafe`, redacted `Debug`/errors that never print secret values
//!     or raw paths)
//! - **Known differences** (`docs/tasks/M2-batch50.yaml` M2-101):
//!   - Ambient `process.env`, `process.cwd()`, `process.platform`, and filesystem
//!     `readFileSync` / `process.loadEnvFile` are replaced by explicit caller
//!     injection (`process_values`, [`DotenvLayerInput`], [`LaunchPlatform`]);
//!     `loadLayeredEnv` process-env mutation is intentionally omitted so pure
//!     consumers stay side-effect-free.
//!   - [`parse_dotenv`] follows Node `util.parseEnv` (`node_dotenv.cc`) for
//!     `KEY=VALUE`, `export ` prefix, single/double/backtick quotes, multiline
//!     values, `\n` expansion in double quotes only, full-line and inline `#`
//!     comments, unclosed-quote line fallback, duplicate-key last-wins, and
//!     malformed-line skipping (recorded in `skipped_lines` count only), with
//!     two explicit safety hardenings: (1) trailing horizontal whitespace after
//!     `=` before `\n` (e.g. `E2=   \nE3=ok`) parses `E2=""` rather than bleeding
//!     the next line into `E2`, and (2) NUL bytes and Bar v2 byte/count caps fail
//!     closed instead of unbounded allocation.
//!   - `Process` layers with `path: Some(_)` fail closed with `InvalidLayer` so
//!     `process` entries can never carry a file path.
//!   - `Debug` on entries, layer inputs, snapshots, parsed `.env` results, and
//!     errors redacts all values and raw paths to lengths/counts only; bootstrap
//!     rejection errors report ONLY rejected variable names, sources, and reasons.

#![forbid(unsafe_code)]

pub mod dotenv;
pub mod error;
pub mod snapshot;

use harness_caps::Cap;

pub use dotenv::{
    audit_dotenv_entries, build_layered_launch_environment, classify_bootstrap_name,
    is_bootstrap_only, is_home_layer_route_name, parse_and_validate_dotenv_layer, parse_dotenv,
    parse_dotenv_with_limits, validate_dotenv_entries, DotenvLayerInput, ParsedDotenv,
    BOOTSTRAP_NAMES, BOOTSTRAP_PREFIXES, HOME_LAYER_ENDPOINT_NAMES, HOME_LAYER_PROXY_NAMES,
};
pub use error::{
    BootstrapRejectionReason, LaunchEnvironmentError, LaunchEnvironmentErrorCode,
    RejectedBootstrapVar,
};
pub use snapshot::{
    create_launch_environment_snapshot, create_launch_environment_snapshot_with_limits,
    launch_environment_of, launched_through_ssh, LaunchEnvironmentEntry,
    LaunchEnvironmentLayerInput, LaunchEnvironmentLimits, LaunchEnvironmentSnapshot,
    LaunchEnvironmentSource, LaunchPlatform, DEFAULT_MAX_DOTENV_BYTES,
    DEFAULT_MAX_ENTRIES_PER_LAYER, DEFAULT_MAX_LAYERS, DEFAULT_MAX_NAME_BYTES,
    DEFAULT_MAX_PATH_BYTES, DEFAULT_MAX_TOTAL_BYTES, DEFAULT_MAX_VALUE_BYTES,
    DSH_LAUNCH_ENVIRONMENT_KEY, SOURCE_ORDER,
};

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}
