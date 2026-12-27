//! `harness-cli` — CLI launcher command-line snapshot, pure launcher argument splitting,
//! startup readiness/exit signals, and deterministic headless boot composition subset.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:15-75,132-168` (`CmdlineArgs`, `AppExit`,
//!     `AppReady`, `CmdlineHost`, `provideCmdline`, `parseCmdline` terminal help/version/error
//!     semantics where rejected/terminal parses never run the command action)
//!   - `upstream/dsh/packages/boot/cmdline/README.md:34,62,132` (positional split & single `--`
//!     consumption semantics)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:176-184,810` (`--profile <name>`,
//!     profile name validation rejecting `""`, `/`, `\`, `.`, `..`, `node_modules`;
//!     `--dump-default-config`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:96-109,548-657` & `README.md:52,56,67`
//!     (`resolveConfigPath` `--config <path>`, `--patch <path>`, `--from-default-profile <template>`,
//!     `--dump-config`, `--dump-config-schema`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:27,93-102` (`overlayPaths` in argv order)
//!   - `upstream/dsh/packages/bundle/{base,headless}/cordis.patch.yml` &
//!     `sdk-preset/presets/standard.patch.yml` (disk config & agent-preset composition samples)
//!   - `upstream/dsh/packages/llm/llm-deepseek/src/{config,adapter,host}.ts` (`DEEPSEEK_BASE_URL`
//!     fallback, fail-closed `MISSING_CREDENTIAL`, Messages provider wiring)
//!   - `upstream/dsh/vendor/cordis/src/{context,events,fiber,reflect,registry}.ts` (canonical Cordis
//!     contract-diff scenario parity in `contract_diff.rs`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O in library code; all host
//!     capabilities, clocks, logs, providers, and approval answerers are explicitly injected)
//!   - `upstream/blood-guide/ownership.txt:39-48` (linear / explicit resource consumption via
//!     `#[must_use]` `Disposable`, `AgentLoop::close(self)`, and `ActiveSession::finish(self)` /
//!     `abort(self)`, Invariant #4)
//!   - `upstream/blood-guide/packages.txt:15-30` (deny-by-default `CapabilityGate` with explicit
//!     one-shot approval, Invariant #2)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums making illegal states unrepresentable)
//!   - `upstream/blood-guide/testing.txt:23-29` (in-memory deterministic replay via `SimHost`)
//!   - `docs/blood-design.md` §1–§4, §6, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`)**:
//!   - Pure-std `split_launcher_args()` replaces Node/Commander CLI parsing without external
//!     dependencies. Unknown `-...` flags in launcher position return structured `HarnessError`
//!     (`ErrorCode::InvalidInput`) instead of being silently swallowed; inner app flags are passed
//!     verbatim after `--` or after the first positional subcommand token.
//!   - `boot.rs` is an explicit `own-design` headless composition layer wiring M1 crates
//!     (`AgentPresetRegistry` + `Loader::plan` + `ToolsService` + `ApprovalService` + `AgentLoop` +
//!     `ActiveSession` + `SimHost` / `MockProvider`) with zero direct filesystem/network/clock I/O
//!     in library code (only `src/main.rs` touches `std::env::args`, `println!`/`eprintln!`, and
//!     `std::process::exit`).

pub mod boot;
pub mod cmdline;
pub mod config_wiring;
pub mod contract_diff;
pub mod host;
pub mod launcher;
pub mod provider_wiring;
pub mod smoke;
pub mod tools;

pub use boot::{
    run_cli_with_env, run_cli_with_host, run_demo, run_headless, DemoRunOutput,
    HeadlessBootOutcome, HeadlessRunConfig, HeadlessRunReport,
};
pub use cmdline::{
    dispatch_cmdline_action, provide_cmdline, AppExit, AppReady, CmdlineArgs, CmdlineHost,
    CmdlineOutcome, TerminalOutcome,
};
pub use config_wiring::{
    load_and_compose_disk_config, render_default_config_dump, ComposedDiskConfig, DiskConfigHost,
    LiveDiskConfigHost, MemoryDiskConfigHost,
};
pub use contract_diff::run_cordis_contract_scenario;
pub use host::{LiveHost, LiveHostConfig, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_PROCESS_TIMEOUT_MS};
pub use launcher::{
    render_help_text, render_version_text, split_launcher_args, validate_profile_name,
    LauncherInvocation, LauncherOptions, LauncherParseResult,
};
pub use provider_wiring::{
    resolve_cli_provider, AssembledMessagesProvider, CliProviderResolution,
    ENV_DEEPSEEK_BASE_URL, ENV_LLM_API_KEY_ENV, ENV_LLM_BASE_URL, ENV_LLM_MODEL,
    ENV_LLM_PROVIDER_ID,
};
pub use smoke::{
    extract_endpoint_host, guard_public_endpoint_opt_in, redact_harness_error,
    resolve_smoke_provider, run_smoke_session, SmokeMode, SmokeReport, SmokeSessionConfig,
};
pub use tools::{
    coding_tools, fs_edit_tool, fs_read_tool, fs_write_tool, shell_tool, CodingToolsConfig,
};
