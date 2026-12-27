//! `harnessx` binary entry point (thin I/O shell over pure `harness_cli` library).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:137-168` (`--help`/`--version` exit 0,
//!     rejected arguments exit non-zero without starting actions)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:96-109` (`resolveConfigPath` relative to
//!     process `cwd`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:11-23` (thin root `main` shell; library code holds zero
//!     direct `std::env`/`std::fs`/`std::process` I/O; bin injects `ProcessEnvLookup` and
//!     `LiveDiskConfigHost` at the edge)
//! - **Own design (`own-design`)**:
//!   - Delegates to `harness_cli::run_cli_with_host` so `--help`/`--version`/`--contract-diff`,
//!     `--config`/`--patch`/`--dump-config` disk wiring, `--smoke-live` env-gated smoke probe,
//!     and offline `MockProvider` demo all flow through one unit-tested library entrypoint.

use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cwd = std::env::current_dir().unwrap_or_else(|err| {
        eprintln!("harnessx: failed to determine current working directory: {err}");
        std::process::exit(1);
    });
    let env_lookup = Arc::new(harness_transport::ProcessEnvLookup);
    let config_host = Arc::new(harness_cli::LiveDiskConfigHost::new(cwd));

    match harness_cli::run_cli_with_host(&args, env_lookup, config_host) {
        Ok(output) => {
            println!("{}", output.stdout);
            std::process::exit(output.exit_code);
        }
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
