//! Pure launcher argument splitter and profile-name validator.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:176-184` (`--profile <name>`,
//!     `resolveProfileDir` rejecting `""`, `/`, `\`, `.`, `..`, `node_modules`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:810` (`--dump-default-config`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:96-109,548` & `README.md:52,56,67`
//!     (`resolveConfigPath` `--config <path>`, `--from-default-profile <template>`,
//!     `--patch <path>`, `--dump-config`, `--dump-config-schema`)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile-context.ts:27` (`overlayPaths` in argv order)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:13-15,137-143` (verbatim `inner_args` in
//!     argv order; help/version/grammar rejection are terminal and never run actions)
//!   - `upstream/dsh/packages/boot/cmdline/README.md:132` (positional split + single `--`
//!     separator consumption so `-- --` preserves a literal `--` for the inner app)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (100% pure function, zero direct I/O)
//!   - `upstream/blood-guide/style.txt:36-46` (closed `LauncherParseResult` enum)
//!   - `AGENTS.md` §6 (structured `HarnessError` for every parse/validation failure)
//! - **Own design (`own-design`)**:
//!   - Per M1-009 acceptance ("未知 launcher flag 结构化报错，不静默吞"), an unrecognized `-...`
//!     token in launcher position (before `--` and before any positional subcommand/argument)
//!     returns `Err(HarnessError { code: ErrorCode::InvalidInput, .. })` instead of silently
//!     forwarding it. Callers pass inner app flags after `--` (e.g. `harnessx --profile tui --
//!     --resume abc`) or after a positional subcommand (e.g. `harnessx --profile tui run --resume
//!     abc`).

use harness_types::{ErrorCode, HarnessError};

use crate::cmdline::{CmdlineArgs, CmdlineOutcome, TerminalOutcome};

/// Structured help text printed for `-h` / `--help`.
pub fn render_help_text() -> String {
    concat!(
        "harnessx ",
        env!("CARGO_PKG_VERSION"),
        " (DSH baseline: 0.4.0rc1 @ a27af8b2)\n",
        "USAGE:\n",
        "  harnessx [LAUNCHER_FLAGS] [-- <INNER_ARGS>...]\n",
        "  harnessx [LAUNCHER_FLAGS] <COMMAND> [INNER_ARGS...]\n",
        "\n",
        "LAUNCHER FLAGS:\n",
        "  --config <path>                  Load root cordis.yml from disk (fail-closed)\n",
        "  --profile <name>                 Select agent profile / preset name\n",
        "  --from-default-profile <tmpl>    Initialize custom profile from shipped template\n",
        "  --patch <path>                   Append overlay patch file (repeatable, argv order)\n",
        "  --workspace <dir>                Confine LiveHost coding tools and session log to dir\n",
        "  --dump-config                    Preview effective composed configuration (secret-free)\n",
        "  --dump-config-schema             Dump composed plugin configuration JSON Schema\n",
        "  --dump-default-config            Preview bundles-only default configuration\n",
        "  --contract-diff                  Emit canonical Cordis contract-diff JSONL events\n",
        "  --smoke-live                     Explicitly gated live/loopback Messages smoke probe\n",
        "  -h, --help                       Print structured help and exit 0\n",
        "  -V, --version                    Print version and upstream baseline and exit 0\n",
        "\n",
        "LIVE PROVIDER ENV (fail-closed; public endpoints require --smoke-live):\n",
        "  HARNESSX_LLM_BASE_URL            Messages API base URL (fallback: DEEPSEEK_BASE_URL)\n",
        "  HARNESSX_LLM_MODEL               Model id (e.g. deepseek-flash)\n",
        "  HARNESSX_LLM_API_KEY_ENV         Env var NAME holding the API key (e.g. DEEPSEEK_API_KEY)\n",
        "  HARNESSX_LLM_PROVIDER_ID         Optional provider route id (default: deepseek)\n",
        "\n",
        "DEFAULT ACTION:\n",
        "  Running `harnessx` with no live LLM env config and no inner arguments executes a\n",
        "  deterministic offline MockProvider demo and prints the session event summary.\n",
    )
    .to_owned()
}

/// Structured version text printed for `-V` / `--version`.
pub fn render_version_text() -> String {
    format!(
        "harnessx {} (upstream baseline: dsh 0.4.0rc1 @ a27af8b2)",
        env!("CARGO_PKG_VERSION")
    )
}

/// Validated launcher-owned options parsed from the prefix of argv.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LauncherOptions {
    /// Root `cordis.yml` path on disk (`--config <path>`).
    pub config: Option<String>,
    /// Selected profile / preset name (`--profile <name>`).
    pub profile: Option<String>,
    /// Shipped template name (`--from-default-profile <template>`).
    pub from_default_profile: Option<String>,
    /// Repeatable `--patch <path>` overlays in exact argv order.
    pub patches: Vec<String>,
    /// Optional workspace directory for `LiveHost` coding tools & session log (`--workspace <dir>`).
    pub workspace: Option<String>,
    /// `--dump-config` flag.
    pub dump_config: bool,
    /// `--dump-config-schema` flag.
    pub dump_config_schema: bool,
    /// `--dump-default-config` flag.
    pub dump_default_config: bool,
    /// `--contract-diff` flag emitting canonical Cordis contract-diff JSONL lines.
    pub contract_diff: bool,
    /// `--smoke-live` flag explicitly gating live/loopback Messages smoke execution.
    pub smoke_live: bool,
}

/// Result of splitting launcher flags from verbatim inner arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LauncherInvocation {
    /// Parsed launcher-owned options.
    pub options: LauncherOptions,
    /// Verbatim inner arguments after launcher flags (and optional single `--`), in exact argv
    /// order.
    pub inner_args: CmdlineArgs,
}

/// Terminal-aware result of [`split_launcher_args`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LauncherParseResult {
    /// Launcher flags parsed cleanly; caller may proceed to boot/action with `LauncherInvocation`.
    Invocation(LauncherInvocation),
    /// Terminal `-h` / `--help` request (exit `0`; MUST NOT run action).
    Help(String),
    /// Terminal `-V` / `--version` request (exit `0`; MUST NOT run action).
    Version(String),
}

impl LauncherParseResult {
    /// Convert into [`CmdlineOutcome`] for [`crate::cmdline::dispatch_cmdline_action`].
    pub fn into_cmdline_outcome(self) -> CmdlineOutcome<LauncherInvocation> {
        match self {
            Self::Invocation(inv) => CmdlineOutcome::Parsed(inv),
            Self::Help(text) => CmdlineOutcome::Terminal(TerminalOutcome::Help(text)),
            Self::Version(text) => CmdlineOutcome::Terminal(TerminalOutcome::Version(text)),
        }
    }
}

/// Validate a DSH profile name according to `resolveProfileDir`
/// (`upstream/dsh/packages/boot/app-boot/src/profile.ts:179-184`):
/// rejects empty string, `/`, `\`, `.`, `..`, and `node_modules`.
pub fn validate_profile_name(name: &str) -> Result<(), HarnessError> {
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
        || name == "node_modules"
    {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "valid profile name (non-empty, not `.`, `..`, `node_modules`, and containing no `/` or `\\`)",
            format!("invalid profile name {name:?}"),
            "harness-cli::launcher::validate_profile_name (upstream: packages/boot/app-boot/src/profile.ts:179)",
            "pass a plain profile name such as `--profile default` or `--profile tui`",
        ));
    }
    Ok(())
}

/// Pure function splitting DSH launcher flags from verbatim `inner_args` in argv order.
///
/// Rules:
/// - Known launcher flags (`--profile`, `--from-default-profile`, `--patch`, `--dump-config`,
///   `--dump-config-schema`, `--dump-default-config`) are consumed from the leading launcher prefix.
/// - `-h` / `--help` and `-V` / `--version` in launcher position return terminal
///   [`LauncherParseResult::Help`] / [`LauncherParseResult::Version`] immediately.
/// - `--` consumes exactly one `--` separator; every subsequent token (including another `--`,
///   `--help`, or `--patch`) is preserved verbatim in `inner_args` in exact argv order.
/// - The first non-flag positional token starts `inner_args`, preserving it and every following
///   token verbatim in exact argv order (positional split per `cmdline/README.md:132`).
/// - Any unrecognized `-...` flag in launcher position (before `--` and before a positional token)
///   returns a structured `Err(HarnessError { code: ErrorCode::InvalidInput, .. })` instead of
///   being silently swallowed.
pub fn split_launcher_args<S: AsRef<str>>(argv: &[S]) -> Result<LauncherParseResult, HarnessError> {
    let mut options = LauncherOptions::default();
    let mut i = 0;

    while i < argv.len() {
        let token = argv[i].as_ref();

        if token == "--" {
            let rest: Vec<String> = argv[i + 1..].iter().map(|s| s.as_ref().to_owned()).collect();
            return Ok(LauncherParseResult::Invocation(LauncherInvocation {
                options,
                inner_args: CmdlineArgs::new(rest),
            }));
        }

        if token == "-h" || token == "--help" {
            return Ok(LauncherParseResult::Help(render_help_text()));
        }

        if token == "-V" || token == "--version" {
            return Ok(LauncherParseResult::Version(render_version_text()));
        }

        if token == "--dump-config" {
            options.dump_config = true;
            i += 1;
            continue;
        }

        if token == "--dump-config-schema" {
            options.dump_config_schema = true;
            i += 1;
            continue;
        }

        if token == "--dump-default-config" {
            options.dump_default_config = true;
            i += 1;
            continue;
        }

        if token == "--contract-diff" {
            options.contract_diff = true;
            i += 1;
            continue;
        }

        if token == "--smoke-live" {
            options.smoke_live = true;
            i += 1;
            continue;
        }

        if let Some(value) = take_flag_value(argv, &mut i, "--config")? {
            if value.trim().is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "non-empty config path after `--config`",
                    format!("empty `--config` value {value:?}"),
                    "harness-cli::launcher::split_launcher_args (upstream: packages/boot/app-boot/src/index.ts:96)",
                    "provide a cordis.yml file path such as `--config ./cordis.yml`",
                ));
            }
            options.config = Some(value);
            continue;
        }

        if let Some(value) = take_flag_value(argv, &mut i, "--workspace")? {
            if value.trim().is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "non-empty directory path after `--workspace`",
                    format!("empty `--workspace` value {value:?}"),
                    "harness-cli::launcher::split_launcher_args",
                    "provide an existing workspace directory path such as `--workspace ./workdir`",
                ));
            }
            options.workspace = Some(value);
            continue;
        }

        if let Some(value) = take_flag_value(argv, &mut i, "--profile")? {
            validate_profile_name(&value)?;
            options.profile = Some(value);
            continue;
        }

        if let Some(value) = take_flag_value(argv, &mut i, "--from-default-profile")? {
            validate_profile_name(&value)?;
            options.from_default_profile = Some(value);
            continue;
        }

        if let Some(value) = take_flag_value(argv, &mut i, "--patch")? {
            if value.trim().is_empty() {
                return Err(HarnessError::new(
                    ErrorCode::InvalidInput,
                    "non-empty overlay path after `--patch`",
                    format!("empty `--patch` value {value:?}"),
                    "harness-cli::launcher::split_launcher_args (upstream: packages/boot/app-boot/src/index.ts:548)",
                    "provide a file path such as `--patch ./override.patch.yml`",
                ));
            }
            options.patches.push(value);
            continue;
        }

        if token.starts_with('-') && token != "-" {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "known launcher flag (--config, --profile, --from-default-profile, --patch, --workspace, --dump-config, --dump-config-schema, --dump-default-config, --contract-diff, --smoke-live, -h/--help, -V/--version) or `--` before app flags",
                format!("unknown launcher flag {token:?}"),
                "harness-cli::launcher::split_launcher_args",
                format!("check the flag spelling, pass `--help`, or place `--` before inner app flag `{token}`"),
            ));
        }

        // First positional token starts verbatim inner_args (cmdline/README.md:132).
        let rest: Vec<String> = argv[i..].iter().map(|s| s.as_ref().to_owned()).collect();
        return Ok(LauncherParseResult::Invocation(LauncherInvocation {
            options,
            inner_args: CmdlineArgs::new(rest),
        }));
    }

    Ok(LauncherParseResult::Invocation(LauncherInvocation {
        options,
        inner_args: CmdlineArgs::empty(),
    }))
}

fn take_flag_value<S: AsRef<str>>(
    argv: &[S],
    index: &mut usize,
    flag: &str,
) -> Result<Option<String>, HarnessError> {
    let token = argv[*index].as_ref();
    if token == flag {
        let Some(next) = argv.get(*index + 1) else {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!("value argument following `{flag}`"),
                format!("missing value after `{flag}`"),
                "harness-cli::launcher::split_launcher_args",
                format!("supply a value after `{flag}`, e.g. `{flag} <value>`"),
            ));
        };
        let value = next.as_ref().to_owned();
        *index += 2;
        return Ok(Some(value));
    }

    if let Some(rest) = token.strip_prefix(flag) {
        if let Some(val) = rest.strip_prefix('=') {
            *index += 1;
            return Ok(Some(val.to_owned()));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_launcher_args_extracts_known_flags_and_preserves_verbatim_inner_args_after_separator() {
        let parsed = split_launcher_args(&[
            "--profile",
            "tui",
            "--patch",
            "first.patch.yml",
            "--patch=second.patch.yml",
            "--from-default-profile=web",
            "--dump-config",
            "--",
            "--resume",
            "abc",
            "--patch",
            "app-owned.yml",
            "--help",
        ])
        .unwrap();

        let LauncherParseResult::Invocation(inv) = parsed else {
            panic!("expected Invocation, got {parsed:?}");
        };
        assert_eq!(inv.options.profile.as_deref(), Some("tui"));
        assert_eq!(inv.options.from_default_profile.as_deref(), Some("web"));
        assert_eq!(
            inv.options.patches,
            vec!["first.patch.yml", "second.patch.yml"]
        );
        assert!(inv.options.dump_config);
        assert!(!inv.options.dump_config_schema);
        assert!(!inv.options.dump_default_config);
        // Every token after `--` stays verbatim in exact argv order (including `--patch` and `--help`).
        assert_eq!(
            inv.inner_args.get(),
            &["--resume", "abc", "--patch", "app-owned.yml", "--help"]
        );
    }

    #[test]
    fn split_launcher_args_positional_split_and_double_dash_forwarding() {
        // Positional token begins inner_args; subsequent `--patch` belongs to the app.
        let pos = split_launcher_args(&[
            "--profile=default",
            "serve",
            "--port",
            "8080",
            "--patch",
            "ignored-by-launcher.yml",
        ])
        .unwrap();
        let LauncherParseResult::Invocation(inv) = pos else {
            panic!("expected Invocation");
        };
        assert_eq!(inv.options.profile.as_deref(), Some("default"));
        assert!(inv.options.patches.is_empty());
        assert_eq!(
            inv.inner_args.get(),
            &["serve", "--port", "8080", "--patch", "ignored-by-launcher.yml"]
        );

        // Consumes exactly ONE `--`, so `-- --` passes a literal `--` to the inner app.
        let literal_sep = split_launcher_args(&["--", "--", "--flag"]).unwrap();
        let LauncherParseResult::Invocation(inv2) = literal_sep else {
            panic!("expected Invocation");
        };
        assert_eq!(inv2.inner_args.get(), &["--", "--flag"]);
    }

    #[test]
    fn split_launcher_args_returns_terminal_help_and_version() {
        for flag in ["-h", "--help"] {
            let res = split_launcher_args(&["--profile", "default", flag]).unwrap();
            assert!(
                matches!(res, LauncherParseResult::Help(ref s) if s.contains("USAGE:") && s.contains("--profile")),
                "expected Help for {flag}, got {res:?}"
            );
        }

        for flag in ["-V", "--version"] {
            let res = split_launcher_args(&[flag]).unwrap();
            assert!(
                matches!(res, LauncherParseResult::Version(ref s) if s.contains("harnessx") && s.contains("0.4.0rc1")),
                "expected Version for {flag}, got {res:?}"
            );
        }
    }

    #[test]
    fn split_launcher_args_rejects_unknown_flags_missing_values_and_invalid_profile_names() {
        // Unknown launcher flag must return structured InvalidInput (never silently swallowed).
        let unk = split_launcher_args(&["--bogus-flag"]).unwrap_err();
        assert_eq!(unk.code, ErrorCode::InvalidInput);
        assert!(unk.found.contains("--bogus-flag"));

        let unk_after_profile =
            split_launcher_args(&["--profile", "default", "--unknown"]).unwrap_err();
        assert_eq!(unk_after_profile.code, ErrorCode::InvalidInput);
        assert!(unk_after_profile.found.contains("--unknown"));

        // Missing value for value-taking flags.
        for missing in [
            ["--config"],
            ["--profile"],
            ["--patch"],
            ["--workspace"],
            ["--from-default-profile"],
        ] {
            let err = split_launcher_args(&missing).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput);
            assert!(err.found.contains("missing value"));
        }

        // Empty `--config` / `--workspace` values rejected.
        assert_eq!(
            split_launcher_args(&["--config="]).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        assert_eq!(
            split_launcher_args(&["--workspace=   "]).unwrap_err().code,
            ErrorCode::InvalidInput
        );

        // Invalid profile names rejected per profile.ts:179-184.
        for bad in ["", ".", "..", "a/b", "a\\b", "node_modules"] {
            let err = split_launcher_args(&["--profile", bad]).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "should reject {bad:?}");
        }
    }
}
