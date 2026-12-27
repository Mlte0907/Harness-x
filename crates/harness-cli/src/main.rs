//! `harnessx` binary entry point (thin I/O shell over pure `harness_cli` library).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:137-168` (`--help`/`--version` exit 0,
//!     rejected arguments exit non-zero without starting actions)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:11-23` (thin root `main` shell; library code holds zero
//!     direct `std::env`/`std::process` I/O; bin injects `ProcessEnvLookup` at the edge)
//! - **Own design (`own-design`)**:
//!   - Delegates to `harness_cli::run_cli_with_env` so `--help`/`--version`/`--contract-diff`,
//!     offline `MockProvider` demo (when no live LLM env vars are set), and fail-closed
//!     `MessagesProvider` wiring all flow through one pure, unit-tested entry point.

use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match harness_cli::run_cli_with_env(&args, Arc::new(harness_transport::ProcessEnvLookup)) {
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
