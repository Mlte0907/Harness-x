//! `harness-exec` — Subprocess capability seam, local POSIX process-group provider with bounded
//! tail/spill output collection, bash-local shell executor, managed `DSH_*` shell-env registry,
//! and model-facing `bash` / `bash_output` / `bash_kill` tools.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subprocess/subprocess/src/types.ts:12-199` (`DSH_ENV_PREFIX`,
//!     `CollectedOutput`, `SubprocessStdinMode`, `SubprocessCollect`, `SubprocessOutputMode`,
//!     `SubprocessStdio`, `SubprocessSpawnSpec`, `SubprocessOutcome`, `SubprocessOutputRead`,
//!     `SubprocessOutputReader`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/error.ts:15-82` (`SUBPROCESS_ERROR_CODES`,
//!     `SubprocessError`, `SubprocessExecutableNotFoundError`, `subprocessSpawnFailure`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/index.ts:46-82,126-143`
//!     (`SENSITIVE_ENV_PATTERN`, `scrubbedParentEnv`, `SubprocessRuntime::resolveExecutable`)
//!   - `upstream/dsh/packages/subprocess/subprocess/src/control.ts:7-10`
//!     (`SUBPROCESS_CONTROL_FD=7`, `SUBPROCESS_CONTROL_ENV`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/index.ts:154-194`
//!     (`LocalSubprocessRuntime::resolveExecutable`, `isExecutableFile`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/spawn.ts:44-500`
//!     (`childEnv`, `killGroup`, `validateSubprocessSpec`, `bindManagedProcess`, `spawnSubprocess`)
//!   - `upstream/dsh/packages/subprocess/subprocess-local/src/output.ts:18-305`
//!     (`OutputCollector` bounded tail + lazy exclusive spill file + cap discard + offset `readFrom`)
//!   - `upstream/dsh/packages/shell/shell/src/types.ts:15-248` (`ShellDialect`, `ShellProgram`,
//!     `ShellObservedStreams`, `ShellSandboxInfo`, `ShellExpiryPolicy`, `ShellExecRequest`,
//!     `ShellExecSpec`, `ShellRunResult`, `ShellProcessStatus`, `ShellProcessRead`, `ShellProcess`)
//!   - `upstream/dsh/packages/shell/shell/src/index.ts` (`ShellExecutor`)
//!   - `upstream/dsh/packages/shell/shell/src/render.ts:14-42` (`ParsedExitStatus`, `parseExitStatus`)
//!   - `upstream/dsh/packages/shell/bash-local/src/index.ts:27-409` (`ENV_OVERRIDES`,
//!     `LocalBashExecutor::resolve`, `execute`, `start`, consuming `readOutput`, idempotent `kill`)
//!   - `upstream/dsh/packages/shell/shell-env/src/{index,error}.ts` (`ShellEnvRegistry`,
//!     `RESERVED_BASH_ENV_KEYS`, `SHELL_ENV_CONTRIBUTION_INVALID`, `register`, `collect`, `list`)
//!   - `upstream/dsh/packages/shell/tool-bash/src/{index,background,render}.ts` (`bash` tool
//!     validation, foreground rendering with spill path notice, background handle semantics)
//!   - `upstream/dsh/packages/terminal/terminal/src/{types,error,index}.ts`
//!     (`TerminalSessionId`, `TerminalWaitReason`, `TerminalSignal`, `TerminalSessionStatus`,
//!     `TerminalSessionControl`, `TerminalSpawnRequest`, `TerminalBackendSpawnSpec`,
//!     `TerminalSendRequest`, `TerminalSendRead`, `TerminalSendResult`, `TerminalSendOperation`,
//!     `TerminalReadRequest`, `TerminalReadResult`, `TerminalSignalResult`,
//!     `TerminalSessionSnapshot`, `TerminalSpawnResult`, `TerminalBackendSession`,
//!     `TerminalBackend`, `TERMINAL_ERROR_CODES`, `TerminalErrorCode`, `TerminalError`,
//!     `TerminalSessionService`)
//!   - `upstream/dsh/packages/terminal/terminal-bash/src/{config,sanitize,session,index}.ts`
//!     (`TerminalBashConfig`, `ResolvedTerminalBashConfig`, `TerminalSanitizer`,
//!     `normalize_terminal_text`, `BoundedTextBuffer`, `utf8_tail`, `LocalPtySession`,
//!     `BashTerminalBackend`, `bash_terminal_env`)
//!   - `upstream/dsh/packages/util/timeout/src/index.ts:24` (`MAX_TIMER_DELAY_MS`)
//!   - `upstream/dsh/packages/util/home-paths/src/index.ts:10-137` (`DSH_HOME_ENV`, `resolveDshHome`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (all OS subprocess/fs I/O isolated inside
//!     `harness-exec`; `harness-core` retains zero ambient side effects, Invariant #3)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` + consuming `close(self)` on
//!     `LocalSubprocessHandle` and `ShellProcess`, Invariant #4)
//!   - `upstream/blood-guide/traps.txt` & `upstream/blood-guide/style.txt:36-46` (closed enums
//!     preventing illegal states such as simultaneous `timed_out && aborted`; lossy UTF-8 decoding
//!     for external process byte streams)
//!   - `docs/blood-design.md` §1–§4, §7 & `AGENTS.md` §4 Invariants #1–#4, §6
//! - **Own design (`own-design`) & Known Differences (matching `docs/tasks/M2-batch1.yaml`)**:
//!   - Synchronous pure-`std` API replaces Node `Promise`/`AbortSignal`/Node streams (`Arc<AtomicBool>`
//!     cancellation; pipe mode exposes `std::process::{ChildStdin, ChildStdout, ChildStderr}`).
//!   - Managed process range is a POSIX process group (`CommandExt::process_group(0)` +
//!     `extern "C" kill(-pgid, sig)` for `SIGTERM -> grace_ms -> SIGKILL`); Linux `process_group_alive`
//!     additionally scans `/proc/<pid>/stat` to exclude zombie (`Z`) / dead (`X`) members left under
//!     non-reaping PID 1 (falling back to `kill` when `/proc` is unreadable/unparseable; M2-011);
//!     Linux systemd-scope and `win32-process` job runners are deferred (grandchildren escaping via
//!     `setsid` are outside observation range; non-Unix targets fall back to `child.kill()`).
//!   - `control` fd 7 constants (`SUBPROCESS_CONTROL_FD`, `SUBPROCESS_CONTROL_ENV`) are registered
//!     only; inherited fd 7 transport (Node-child protocol) is not implemented.
//!   - Persistent terminal/PTY (`terminal`, `terminal_bash`) provides the owner-scoped
//!     registry and pure-`std` Unix bash PTY backend (`posix_openpt`/`grantpt`/`unlockpt`/
//!     `setsid`/`TIOCSCTTY`); model-facing `tool-bash-persistent`, `@xterm/headless` protocol
//!     replies, proxy child env overlay (`proxyEnvironmentForChild`), and Windows/`pwsh`
//!     execution (`ShellDialect::Pwsh`) remain deferred to subsequent M2 batches.
//!   - `SandboxExecutionPolicy` / `ShellSandboxInfo` are type placeholders only (`harness-sandbox`
//!     belongs to the next batch; `LocalBashExecutor` does not claim sandboxing).
//!   - `ShellEnvRegistry` built-ins populate `DSH_HOME`, `DSH_SHELL=1`, and optional `DSH_SESSION_ID`
//!     (`DSH_PROFILE` / `DSH_PROFILE_DIR` / `DSH_INSTALL_DIR` / `DSH_NODE_EXECUTABLE` remain
//!     reserved keys awaiting `app-boot` profileContext).
//!   - `bash` tool background handles use an in-process `BackgroundProcessRegistry` paired with
//!     `bash_output` and `bash_kill` tools (`own-design` until `dsh-jobs` batch); foreground
//!     non-zero exits return `ToolFailure` carrying the rendered output (aligned with `harness-cli`).

pub mod bash_tool;
pub mod local;
pub mod shell;
pub mod shell_env;
pub mod subprocess;
pub mod terminal;
pub mod terminal_bash;

pub use bash_tool::{
    bash_kill_tool, bash_output_tool, bash_tool, bash_tools, render_shell_result, BashEnvSource,
    BackgroundOutputSnapshot, BackgroundProcessRegistry,
};
pub use local::{LocalSubprocess, LocalSubprocessHandle, OutputCollectorHandle, SpillOptions};
pub use shell::{
    parse_exit_status, LocalBashConfig, LocalBashExecutor, ParsedExitStatus,
    SandboxExecutionPolicy, ShellDialect, ShellExecRequest, ShellExecSpec, ShellExpiryPolicy,
    ShellObservedStreams, ShellProcess, ShellProcessRead, ShellProcessStatus, ShellProgram,
    ShellRunResult, ShellSandboxInfo, DEFAULT_GRACE_MS, DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_SPILL_BYTES, DEFAULT_MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, ENV_OVERRIDES,
};
pub use shell_env::{
    is_valid_dsh_env_key, resolve_dsh_home, resolve_dsh_home_with_env, BashEnvContributor,
    BashEnvVariable, BashEnvVariableInfo, ShellEnvError, ShellEnvErrorCode, ShellEnvRegistry,
    ShellEnvResolver, ShellEnvValue, DSH_HOME_KEY, DSH_INSTALL_DIR_KEY, DSH_NODE_EXECUTABLE_KEY,
    DSH_PROFILE_DIR_KEY, DSH_PROFILE_KEY, DSH_SESSION_ID_KEY, DSH_SHELL_KEY,
    RESERVED_BASH_ENV_KEYS, SHELL_ENV_ERROR_CODES,
};
pub use subprocess::{
    build_child_env, child_env, is_dsh_env_name, is_executable_file, is_sensitive_env_name,
    resolve_executable, resolve_executable_with_env, scrubbed_env_from, scrubbed_parent_env,
    subprocess_spawn_failure, CollectedOutput, DshEnvironment, SubprocessCollect,
    SubprocessControlMode, SubprocessError, SubprocessErrorCode, SubprocessOutcome,
    SubprocessOutputMode, SubprocessOutputRead, SubprocessOutputReader, SubprocessSpawnSpec,
    SubprocessSpillConfig, SubprocessStdio, SubprocessStdinMode, DSH_ENV_PREFIX,
    MAX_TIMER_DELAY_MS, SENSITIVE_ENV_SUBSTRINGS, SUBPROCESS_CONTROL_ENV, SUBPROCESS_CONTROL_FD,
    SUBPROCESS_ERROR_CODES,
};
pub use terminal::{
    TerminalBackend, TerminalBackendSession, TerminalBackendSpawnSpec, TerminalBackendToken,
    TerminalError, TerminalErrorCode, TerminalErrorKind, TerminalOwnerId, TerminalReadRequest,
    TerminalReadResult, TerminalSendOperation, TerminalSendRead, TerminalSendRequest,
    TerminalSendResult, TerminalSessionControl, TerminalSessionId, TerminalSessionService,
    TerminalSessionSnapshot, TerminalSessionStatus, TerminalSignal, TerminalSignalResult,
    TerminalSpawnRequest, TerminalSpawnResult, TerminalWaitReason, TERMINAL_ERROR_CODES,
};
pub use terminal_bash::{
    bash_terminal_env, normalize_terminal_text, unsupported_platform_pty_error, utf8_tail,
    BashTerminalBackend, BoundedTextBuffer, LocalPtySession, ResolvedTerminalBashConfig,
    SanitizedChunk, TerminalBashConfig, TerminalSanitizer, CONTROLLED_PROMPT, DEFAULT_BASH_ARGS,
    DEFAULT_BASH_SHELL, DEFAULT_PWSH_ARGS, PROMPT_MARKER_PREFIX,
};
