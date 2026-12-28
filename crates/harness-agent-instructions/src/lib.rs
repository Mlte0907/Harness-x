//! `harness-agent-instructions` — Pure-`std` workspace instruction configuration, SHA-1 content
//! identity, discovery/deduplication rules, precedence-budgeted rendering, snapshot capture, and
//! session state reconciliation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/config.ts:11-141`
//!     (`DEFAULT_PROJECT_ROOT_MARKERS`, `DEFAULT_INSTRUCTION_FILE_CANDIDATES`,
//!     `DEFAULT_LOCAL_INSTRUCTION_FILE_CANDIDATES`, `DEFAULT_MAX_SOURCE_BYTES`,
//!     `Config`, `ResolvedDiscoveryConfig`, `ResolvedConfig`, `workspaceBaselineIdentity`,
//!     `resolveConfig`, `resolveDiscoveryConfig`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/digest.ts:1-28`
//!     (`instructionContentSha1`, `trimmedInstructionDigest`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/files.ts:31-685`
//!     (`InstructionFile`, `LoadedInstructionFile`, `ProbedInstructionFile`,
//!     `ExecutionHostFiles`, `instructionFileKey`, `executionHostHomeFiles`,
//!     `RenderedInstructionSet`, `ScopeInstructionProbe`, `findProjectRoot`,
//!     `ancestorChain`, `descendantDirsBetween`, `relativeDisplay`,
//!     `dedupInstructionFilesByCandidateGroup`, `loadBaselineInstructionSet`,
//!     `scopeInstructionFile`, `probeScopeInstruction`, `readScopeInstruction`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/render.ts:15-586`
//!     (`SYSTEM_REMINDER_OPEN`, `SYSTEM_REMINDER_CLOSE`, intro constants,
//!     `USER_GLOBAL_DIRECTORY`, `AGENTS_GLOBAL_DIRECTORY`, `USER_GLOBAL_DIRECTORIES`,
//!     `USER_GLOBAL_FILE`, `scopeForDisplayPath`, `isUserGlobalDirectory`,
//!     `isExecutionHostHomeDirectory`, `inUserGlobalChain`, `instructionCandidateGroup`,
//!     `escapeProjectDisplayPath`, `candidateScopeKey`, `instructionScopeKey`,
//!     `decodeScopeKey`, `renderInstructionChanges`, `renderAgentInstructionSet`,
//!     `renderAgentInstructions`, two-chain budgeting & UTF-8 boundary truncation)
//!   - `upstream/dsh/packages/context/agent-instructions/src/snapshot.ts:14-283`
//!     (`ProjectSnapshotEntry`, `ProjectSnapshotRequest`, `ProjectInstructionSnapshot`,
//!     `inspectProjectInstructions`, `snapshotFileSystem`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/state.ts:42-490`
//!     (`name`, `AgentInstructionSource`, `InstructionVersionState`, `InstructionVersionUpdate`,
//!     `visibleInstructionChanges`, `baselineInstructionState`,
//!     `retainedInstructionVersionUpdates`, `applyInstructionVersionUpdates`,
//!     `reconcileInstructionContext`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/index.ts:62-162`
//!     (`visibleBaselineSource`, `BaselinePreparation`, `expectedRelativeRoot`,
//!     `filePathFromExecution`, excluded baseline scope calculation)
//!   - `upstream/dsh/packages/util/home-paths/src/index.ts:11-31,122-124,221-238`
//!     (`DSH_HOME_DIR_NAME`, `DEFAULT_DSH_HOME_DISPLAY`, `DSH_HOME_ENV`,
//!     `AGENTS_HOME_DIR_NAME`, `DEFAULT_AGENTS_HOME_DISPLAY`, `AGENTS_HOME_ENV`,
//!     `dshHomeDisplay`, `agentsHomeDisplay`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `AgentInstructionsErrorCode`,
//!     `AgentInstructionAction`, `ScopeInstructionProbe`, `ProjectSnapshotEntry`)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `InstructionSessionState::close(self) -> ClosedInstructionSessionState`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env I/O; caller injects homes and `InstructionProvider`)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/saturating arithmetic, UTF-8 char-boundary
//!     truncation, DoS path-depth/file-count/byte caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; instruction prose, paths, and host names
//!     redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch17.yaml`)**:
//!   - Live filesystem discovery/streaming (`node:fs`, `ctx.fs`), `process.env`/`os.homedir()`
//!     resolution, `execHosts` remote RPC execution, watch invalidation, and Cordis/AgentLoop
//!     `agent/pre-step`/`tools/result`/`session/event` hooks are deferred to the host-wiring batch;
//!     this crate operates synchronously over caller-injected `HomeRoots` and `InstructionProvider`.
//!   - `AgentInstructionsConfig::max_bytes` uses `usize` (`0` disables loading) with a DoS cap
//!     `MAX_RENDER_BYTES_CAP`, and `max_source_bytes` is bounded to `1..=MAX_SOURCE_BYTES_CAP`;
//!     non-finite / negative JS numbers are unrepresentable in Rust's `usize`.
//!   - Pure path traversal helpers (`find_project_root`, `ancestor_chain`, `descendant_dirs_between`)
//!     enforce `MAX_PATH_DEPTH = 64` and `render_agent_instruction_set` enforces
//!     `MAX_RENDER_FILES = 1024` (omitting broadest overflow entries up front) to bound CPU/memory.
//!   - `escape_project_display_path` always prefixes with `./` on collision (POSIX separator),
//!     matching Linux/POSIX hosts; Windows host-specific separator formatting for local project
//!     paths will be handled in host wiring if needed.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod config;
pub mod digest;
pub mod error;
pub mod files;
pub mod paths;
pub mod render;
pub mod snapshot;
pub mod state;

pub use config::{
    resolve_config, resolve_discovery_config, resolve_home_display,
    resolve_instruction_file_candidates, workspace_baseline_identity, AgentInstructionsConfig,
    HomeRoots, ResolvedConfig, ResolvedDiscoveryConfig, AGENTS_HOME_DIR_NAME, AGENTS_HOME_ENV,
    DEFAULT_AGENTS_HOME_DISPLAY, DEFAULT_DSH_HOME_DISPLAY, DEFAULT_INSTRUCTION_FILE_CANDIDATES,
    DEFAULT_LOCAL_INSTRUCTION_FILE_CANDIDATES, DEFAULT_MAX_SOURCE_BYTES,
    DEFAULT_PROJECT_ROOT_MARKERS, DSH_HOME_DIR_NAME, DSH_HOME_ENV, MAX_CANDIDATES,
    MAX_ENTRY_NAME_BYTES, MAX_RENDER_BYTES_CAP, MAX_ROOT_MARKERS, MAX_SOURCE_BYTES_CAP,
};
pub use digest::{instruction_content_sha1, trimmed_instruction_digest};
pub use error::{
    AgentInstructionsError, AgentInstructionsErrorCode, AGENT_INSTRUCTIONS_ERROR_CODES,
};
pub use files::{
    ancestor_chain, dedup_instruction_files_by_candidate_group, descendant_dirs_between,
    discover_baseline_instruction_files, execution_host_home_files, find_project_root,
    instruction_file_key, load_baseline_instruction_set, probe_scope_instruction,
    read_scope_instruction, relative_display, scope_instruction_file, BaselineLoadOptions,
    ExecutionHostFiles, InMemoryEntry, InMemoryInstructionProvider, InstructionProvider,
    ProbedInstructionFile, ProviderFileInfo, ProviderRead, ProviderStat, RenderedInstructionSet,
    ScopeInstructionProbe,
};
pub use paths::{MAX_PATH_BYTES, MAX_PATH_DEPTH};
pub use render::{
    candidate_scope_key, decode_scope_key, escape_instruction_frame_body,
    escape_project_display_path, in_user_global_chain, instruction_candidate_group,
    instruction_scope_key, is_execution_host_home_directory, is_user_global_directory,
    render_agent_instruction_set, render_agent_instructions, render_instruction_changes,
    scope_for_display_path, truncate_utf8, AgentInstructionAction, AgentInstructionChange,
    ChangeRenderItem, DecodedScopeKey, InstructionFile, InstructionHosts, LoadedInstructionFile,
    RenderBaselineOptions, RenderedAgentInstructionSet, RenderedAgentInstructions,
    RenderedInstructionChanges, TruncatedInstruction, ADDITIONAL_INSTRUCTIONS_GUIDANCE,
    AGENTS_GLOBAL_DIRECTORY, AGENT_INSTRUCTIONS_INTRO, COMPACT_AGENT_INSTRUCTIONS_INTRO,
    EMPTY_REPLACEMENT_AGENT_INSTRUCTIONS_INTRO, MAX_RENDER_FILES,
    REPLACEMENT_AGENT_INSTRUCTIONS_INTRO, SCOPE_SEPARATOR, SYSTEM_REMINDER_CLOSE,
    SYSTEM_REMINDER_CLOSE_ESCAPED, SYSTEM_REMINDER_OPEN, USER_GLOBAL_DIRECTORIES,
    USER_GLOBAL_DIRECTORY, USER_GLOBAL_FILE,
};
pub use snapshot::{
    inspect_project_instructions, ProjectInstructionSnapshot, ProjectSnapshotEntry,
    ProjectSnapshotRequest, SnapshotProvider, MAX_SNAPSHOT_CANDIDATES, MAX_SNAPSHOT_PATHS,
};
pub use state::{
    baseline_instruction_state, compute_excluded_baseline_scopes, expected_relative_root,
    file_path_from_tool_call, retained_instruction_version_updates, visible_baseline_source,
    visible_instruction_changes, AgentInstructionSource, BaselinePreparation,
    ClosedInstructionSessionState, InstructionSessionState, InstructionVersionState,
    InstructionVersionUpdate, ReconcileOptions, ReconciledInstructionBatch, PLUGIN_NAME,
};

/// `harness-agent-instructions` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;

    fn test_homes() -> HomeRoots {
        HomeRoots::with_os_home("/home/user")
    }

    // --- Capabilities & Closed Error Codes -----------------------------------

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_and_actions_roundtrip() {
        let codes = [
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig,
            AgentInstructionsErrorCode::AgentInstructionsInvalidInput,
            AgentInstructionsErrorCode::AgentInstructionsSnapshotUnavailable,
            AgentInstructionsErrorCode::AgentInstructionsSessionClosed,
        ];
        assert_eq!(AGENT_INSTRUCTIONS_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(AGENT_INSTRUCTIONS_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(AgentInstructionsErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(AgentInstructionsErrorCode::parse("UNKNOWN"), None);

        for (action, wire) in [
            (AgentInstructionAction::Set, "set"),
            (AgentInstructionAction::Replace, "replace"),
            (AgentInstructionAction::Remove, "remove"),
        ] {
            assert_eq!(action.as_str(), wire);
            assert_eq!(action.to_string(), wire);
            assert_eq!(AgentInstructionAction::parse(wire), Some(action));
        }
        assert_eq!(AgentInstructionAction::parse("delete"), None);
    }

    // --- Digest (FIPS 180-4 SHA-1 + JS trim) ---------------------------------

    #[test]
    fn sha1_matches_fips_180_4_vectors_and_trimmed_digest_collapses_whitespace_and_bom() {
        assert_eq!(
            instruction_content_sha1(""),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            instruction_content_sha1("abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            instruction_content_sha1("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        assert_eq!(
            instruction_content_sha1("中文规则 🚀"),
            instruction_content_sha1("中文规则 🚀")
        );
        // Trimmed digest collapses leading/trailing ASCII space, CJK space, and UTF-8 BOM.
        assert_eq!(
            trimmed_instruction_digest("  \n\tPrefer pnpm.\r\n "),
            trimmed_instruction_digest("\u{FEFF}\u{3000}Prefer pnpm.\u{3000}")
        );
        assert_ne!(
            instruction_content_sha1("Prefer pnpm."),
            instruction_content_sha1("Prefer pnpm.\n")
        );
    }

    // --- Config Defaults, Fail-Closed Validation & Baseline Identity ---------

    #[test]
    fn config_defaults_candidate_sanitization_and_baseline_identity() {
        let homes = test_homes();
        assert_eq!(homes.dsh_home_display(), "~/.dsh");
        assert_eq!(homes.agents_home_display(), "~/.agents");

        let mut custom_homes = homes.clone();
        custom_homes.dsh_home = "/opt/custom-dsh".to_owned();
        assert_eq!(custom_homes.dsh_home_display(), "$DSH_HOME");

        let cfg = AgentInstructionsConfig {
            project_root_markers: None,
            max_bytes: 32_768,
            max_source_bytes: None,
            instruction_file_candidates: Some(vec![
                "AGENTS.md".to_owned(),
                "".to_owned(),
                ".".to_owned(),
                "..".to_owned(),
                "nested/AGENTS.md".to_owned(),
                "win\\CLAUDE.md".to_owned(),
                "CUSTOM.md".to_owned(),
            ]),
            local_instruction_file_candidates: Some(vec![]),
        };
        let resolved = resolve_config(&cfg, &homes).expect("valid config must resolve");
        assert_eq!(resolved.discovery.project_root_markers, vec![".git"]);
        assert_eq!(
            resolved.discovery.instruction_file_candidates,
            vec!["AGENTS.md", "CUSTOM.md"]
        );
        assert!(resolved
            .discovery
            .local_instruction_file_candidates
            .is_empty());
        assert_eq!(resolved.max_source_bytes, DEFAULT_MAX_SOURCE_BYTES);

        let id = workspace_baseline_identity(&resolved, "/repo/packages/app", "/repo");
        assert_eq!(
            id,
            r#"{"projectRoot":"../..","projectRootMarkers":[".git"],"maxBytes":32768,"maxSourceBytes":1048576,"instructionFileCandidates":["AGENTS.md","CUSTOM.md"],"localInstructionFileCandidates":[]}"#
        );
        assert_eq!(
            expected_relative_root(Some(&id), Some(&id), &resolved),
            Some("\"../..\"".to_owned())
        );
        assert_eq!(
            expected_relative_root(Some("different"), Some(&id), &resolved),
            None
        );
    }

    #[test]
    fn config_validation_fails_closed_without_leaking_paths() {
        let homes = test_homes();
        let mut cfg = AgentInstructionsConfig::with_max_bytes(4_096);
        cfg.max_source_bytes = Some(0);
        assert_eq!(
            resolve_config(&cfg, &homes).err().map(|e| e.code),
            Some(AgentInstructionsErrorCode::AgentInstructionsInvalidConfig)
        );

        let mut cfg = AgentInstructionsConfig::with_max_bytes(MAX_RENDER_BYTES_CAP + 1);
        assert_eq!(
            resolve_config(&cfg, &homes).err().map(|e| e.code),
            Some(AgentInstructionsErrorCode::AgentInstructionsInvalidConfig)
        );

        cfg.max_bytes = 4_096;
        cfg.project_root_markers = Some(vec!["secret/marker".to_owned()]);
        let err = resolve_config(&cfg, &homes).expect_err("slash in marker must fail");
        assert_eq!(
            err.code,
            AgentInstructionsErrorCode::AgentInstructionsInvalidConfig
        );
        assert!(!err.to_string().contains("secret/marker"));

        let mut bad_homes = homes;
        bad_homes.dsh_home = "/secret\0home".to_owned();
        let err = resolve_config(&AgentInstructionsConfig::with_max_bytes(4_096), &bad_homes)
            .expect_err("NUL in home must fail");
        assert!(!err.to_string().contains("secret"));
    }

    // --- Scope Keys, Escaping & Pure Discovery Rules -------------------------

    #[test]
    fn scope_keys_escaping_and_execution_host_paths_match_upstream() {
        assert_eq!(
            scope_for_display_path("~/.dsh/AGENTS.md"),
            USER_GLOBAL_DIRECTORY
        );
        assert_eq!(
            scope_for_display_path("$DSH_HOME/AGENTS.md"),
            USER_GLOBAL_DIRECTORY
        );
        assert_eq!(
            scope_for_display_path("~/.agents/AGENTS.md"),
            AGENTS_GLOBAL_DIRECTORY
        );
        assert_eq!(
            scope_for_display_path("$DSH_AGENTS_HOME/AGENTS.md"),
            AGENTS_GLOBAL_DIRECTORY
        );
        assert_eq!(scope_for_display_path("AGENTS.md"), ".");
        assert_eq!(scope_for_display_path("pkg/sub/CLAUDE.md"), "pkg/sub");
        assert_eq!(
            scope_for_display_path("/home/remote/.dsh/AGENTS.md"),
            "/home/remote/.dsh"
        );
        assert!(is_execution_host_home_directory("/home/remote/.dsh"));
        assert!(is_execution_host_home_directory("C:\\Users\\u\\.dsh"));
        assert!(!is_execution_host_home_directory("pkg/sub"));
        assert!(in_user_global_chain("user-global"));
        assert!(in_user_global_chain("agents-global"));
        assert!(in_user_global_chain("/home/remote/.dsh"));
        assert!(!in_user_global_chain("pkg"));
        assert_eq!(
            instruction_candidate_group("agents-global"),
            USER_GLOBAL_DIRECTORY
        );
        assert_eq!(
            instruction_candidate_group("/home/remote/.dsh"),
            USER_GLOBAL_DIRECTORY
        );
        assert_eq!(instruction_candidate_group("pkg"), "pkg");

        // Collision escaping
        assert_eq!(
            escape_project_display_path("user-global/AGENTS.md"),
            "./user-global/AGENTS.md"
        );
        assert_eq!(
            escape_project_display_path("agents-global/AGENTS.md"),
            "./agents-global/AGENTS.md"
        );
        assert_eq!(
            escape_project_display_path("C:/AGENTS.md"),
            "./C:/AGENTS.md"
        );
        assert_eq!(
            escape_project_display_path("pkg/AGENTS.md"),
            "pkg/AGENTS.md"
        );

        let key = instruction_scope_key("pkg/CLAUDE.local.md");
        let decoded = decode_scope_key(&key);
        assert_eq!(decoded.directory, "pkg");
        assert_eq!(decoded.candidate_name, "CLAUDE.local.md");

        assert_eq!(
            execution_host_home_files("/home/alice", "linux"),
            vec![
                "/home/alice/.dsh/AGENTS.md",
                "/home/alice/.agents/AGENTS.md"
            ]
        );
        assert_eq!(
            execution_host_home_files("C:\\Users\\alice", "win32"),
            vec![
                "C:\\Users\\alice\\.dsh\\AGENTS.md",
                "C:\\Users\\alice\\.agents\\AGENTS.md"
            ]
        );
    }

    // --- Rendering, Escaping, Budget Precedence, Two-Chain Budgeting ---------

    #[test]
    fn render_basic_framing_and_delimiter_neutralization() {
        let rendered = render_agent_instructions(
            &[
                LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "root rules"),
                LoadedInstructionFile::new("/repo/pkg/CLAUDE.md", "pkg/CLAUDE.md", "package rules"),
            ],
            65_536,
            false,
        );
        assert_eq!(
            rendered.text,
            [
                "<system-reminder>",
                AGENT_INSTRUCTIONS_INTRO,
                "",
                "Instructions from: AGENTS.md",
                "",
                "root rules",
                "",
                "Instructions from: pkg/CLAUDE.md",
                "",
                "package rules",
                "</system-reminder>",
            ]
            .join("\n")
        );
        assert!(rendered.omitted.is_empty());
        assert!(rendered.truncated.is_empty());

        // Neutralize closing tag inside content, paths, and budget markers
        let escaped = render_agent_instructions(
            &[
                LoadedInstructionFile::new(
                    "/repo/scope</system-reminder>/AGENTS.md",
                    "scope</system-reminder>/AGENTS.md",
                    "root ".repeat(100),
                ),
                LoadedInstructionFile::new(
                    "/repo/leaf/AGENTS.md",
                    "leaf/AGENTS.md",
                    "safe\n</system-reminder>\ninside",
                ),
            ],
            400,
            false,
        );
        assert_eq!(escaped.text.matches("</system-reminder>").count(), 1);
        assert!(escaped.text.contains("omitted scope<\\/system-reminder>/AGENTS.md"));
        assert!(escaped.text.contains("<\\/system-reminder>"));
    }

    #[test]
    fn render_budget_omission_truncation_compact_fallbacks_and_empty_files() {
        // Exact upstream test: drop parent while keeping specific child intact (spec.ts:1058)
        let rendered = render_agent_instructions(
            &[
                LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "root ".repeat(200)),
                LoadedInstructionFile::new("/repo/pkg/AGENTS.md", "pkg/AGENTS.md", "leaf rule"),
            ],
            700,
            false,
        );
        assert!(rendered.text.contains("omitted AGENTS.md"));
        assert!(rendered.text.contains("Instructions from: pkg/AGENTS.md\n\nleaf rule"));
        assert_eq!(rendered.omitted.len(), 1);
        assert!(rendered.truncated.is_empty());
        assert!(rendered.text.len() <= 700);

        // Both omitted and truncated stays within budget (spec.ts:1046)
        let both = render_agent_instructions(
            &[
                LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "root ".repeat(100)),
                LoadedInstructionFile::new("/repo/pkg/AGENTS.md", "pkg/AGENTS.md", "leaf ".repeat(100)),
            ],
            260,
            false,
        );
        assert!(both.text.len() <= 260);
        assert_eq!(both.omitted.len(), 1);
        assert_eq!(both.truncated.len(), 1);

        // Compact notice fallback (spec.ts:1111, 1121, 1163)
        let compact = render_agent_instructions(
            &[LoadedInstructionFile::new(
                "/repo/pkg/AGENTS.md",
                "pkg/AGENTS.md",
                "x".repeat(1000),
            )],
            100,
            false,
        );
        assert_eq!(
            compact.text,
            "Workspace instruction budget 100 bytes: truncated pkg/AGENTS.md from 1000 to 0 bytes"
        );

        let with_heading = render_agent_instructions(
            &[LoadedInstructionFile::new(
                "/repo/pkg/AGENTS.md",
                "pkg/AGENTS.md",
                "x".repeat(1000),
            )],
            120,
            false,
        );
        assert_eq!(
            with_heading.text,
            "Workspace instruction budget 120 bytes: truncated pkg/AGENTS.md from 1000 to 0 bytes\n\nInstructions from: pkg/AGENTS.md\n\n"
        );
        assert_eq!(with_heading.text.len(), 120);

        let tiny = render_agent_instructions(
            &[LoadedInstructionFile::new(
                "/repo/pkg/AGENTS.md",
                "pkg/AGENTS.md",
                "x".repeat(1000),
            )],
            20,
            false,
        );
        assert_eq!(tiny.text, "Workspace instructio");

        // Genuinely empty file is still represented when its heading survives (spec.ts:1136)
        let empty_file = LoadedInstructionFile::new("/repo/pkg/AGENTS.md", "pkg/AGENTS.md", "");
        let empty_set = render_agent_instruction_set(
            std::slice::from_ref(&empty_file),
            &RenderBaselineOptions::new(117),
        );
        assert_eq!(empty_set.included, vec![empty_file]);

        // Disabled budget (max_bytes = 0)
        let disabled = render_agent_instructions(
            &[LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "rules")],
            0,
            false,
        );
        assert!(disabled.text.is_empty());
        assert_eq!(disabled.omitted.len(), 1);
    }

    #[test]
    fn render_two_chain_budget_and_multibyte_utf8_boundaries() {
        // Oversized user-global file truncates within its own budget while project renders whole
        let files = vec![
            LoadedInstructionFile::new(
                "/home/user/.dsh/AGENTS.md",
                "~/.dsh/AGENTS.md",
                "全".repeat(400),
            ),
            LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "项目规则 🚀"),
        ];
        for budget in [1, 10, 51, 200, 500, 900, 4096] {
            let rendered = render_agent_instructions(&files, budget, false);
            assert!(
                rendered.text.len() <= budget.saturating_mul(2),
                "exceeded 2*budget at budget={budget}: len={}",
                rendered.text.len()
            );
            assert!(!rendered.text.contains('\u{FFFD}'));
        }

        // Multibyte change whose first code point cannot fit is not committed (spec.ts:1226)
        let change = AgentInstructionChange {
            action: AgentInstructionAction::Set,
            scope: candidate_scope_key("pkg", "AGENTS.md"),
            path: "pkg/AGENTS.md".to_owned(),
            digest: Some("digest".to_owned()),
        };
        let rendered = render_instruction_changes(
            &[ChangeRenderItem {
                change,
                file: LoadedInstructionFile::new(
                    "/repo/pkg/AGENTS.md",
                    "pkg/AGENTS.md",
                    "😀".repeat(100),
                ),
            }],
            366,
            None,
        );
        assert!(!rendered.text.contains('😀'));
        assert!(rendered.changes.is_empty());

        // Host labels on baseline & change headings
        let hosts = InstructionHosts {
            user_global: "local".to_owned(),
            project: "remote-1".to_owned(),
        };
        let set = render_agent_instruction_set(
            &[
                LoadedInstructionFile::new("/home/user/.dsh/AGENTS.md", "~/.dsh/AGENTS.md", "ug"),
                LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "proj"),
            ],
            &RenderBaselineOptions {
                max_bytes: 4096,
                replace_previous_baseline: false,
                hosts: Some(hosts),
            },
        );
        assert!(set
            .rendered
            .text
            .contains("Instructions from: ~/.dsh/AGENTS.md on host \"local\""));
        assert!(set
            .rendered
            .text
            .contains("Instructions from: AGENTS.md on host \"remote-1\""));
    }

    // --- In-Memory Discovery, Dedup, Snapshot & Session Reconciliation -------

    #[test]
    fn discovery_dedup_snapshot_and_reconcile_end_to_end() {
        let homes = test_homes();
        let cfg = resolve_config(&AgentInstructionsConfig::with_max_bytes(8_192), &homes)
            .expect("valid config");

        let mut provider = InMemoryInstructionProvider::new();
        provider.insert_directory("/repo/.git", "v-git");
        provider.insert_file("/home/user/.dsh/AGENTS.md", "global rule\n", "v1");
        // Identical trimmed content in shared agents root collapses behind ~/.dsh
        provider.insert_file("/home/user/.agents/AGENTS.md", "  global rule  ", "v1");
        provider.insert_file("/repo/AGENTS.md", "repo rule", "v1");
        provider.insert_file("/repo/pkg/AGENTS.md", "pkg rule", "v1");
        provider.insert_file("/repo/pkg/AGENTS.local.md", "pkg local", "v1");

        let baseline_set = load_baseline_instruction_set(
            &cfg,
            &BaselineLoadOptions {
                cwd: "/repo/pkg",
                project_root: None,
                replace_previous_baseline: false,
                hosts: None,
                execution_host: None,
            },
            &provider,
            &provider,
        )
        .expect("baseline load succeeds")
        .expect("baseline non-empty");

        assert_eq!(baseline_set.observed.len(), 5);
        assert_eq!(baseline_set.deduped.len(), 1);
        assert_eq!(
            baseline_set.deduped[0].display_path,
            "~/.agents/AGENTS.md"
        );
        assert_eq!(baseline_set.included.len(), 4);

        // Snapshot capture with expected versions + message limit prioritization
        let (baseline_changes, baseline_versions) =
            baseline_instruction_state(&baseline_set.included);
        let identity = workspace_baseline_identity(&cfg, "/repo/pkg", "/repo");
        let mut expected_versions = BTreeMap::new();
        expected_versions.insert("AGENTS.md".to_owned(), "v1".to_owned());

        let snapshot = inspect_project_instructions(
            &ProjectSnapshotRequest {
                cwd: "/repo/pkg".to_owned(),
                project_root_markers: cfg.discovery.project_root_markers.clone(),
                instruction_file_candidates: cfg.discovery.instruction_file_candidates.clone(),
                local_instruction_file_candidates: cfg
                    .discovery
                    .local_instruction_file_candidates
                    .clone(),
                extra_directories: vec![],
                touched_paths: vec!["nested/file.rs".to_owned()],
                home_files: vec![],
                expected_versions,
                expected_relative_root: expected_relative_root(
                    Some(&identity),
                    Some(&identity),
                    &cfg,
                ),
                max_source_bytes: cfg.max_source_bytes,
            },
            &provider,
            Some(16_384),
        )
        .expect("snapshot succeeds");

        assert_eq!(snapshot.project_root, "/repo");
        assert!(matches!(
            snapshot.entries.get("/repo/AGENTS.md"),
            Some(ProjectSnapshotEntry::Unchanged { .. })
        ));
        assert!(matches!(
            snapshot.entries.get("/repo/pkg/AGENTS.md"),
            Some(ProjectSnapshotEntry::Loaded { .. })
        ));

        // Session reconciliation: modify /repo/pkg/AGENTS.md & touch a nested file with new AGENTS.md
        let mut session = InstructionSessionState::new();
        session.seed_versions(baseline_versions);
        let excluded = compute_excluded_baseline_scopes(
            &baseline_set.observed,
            &baseline_set.deduped,
            &baseline_set.included,
        );
        assert!(excluded.is_empty());
        session.set_preparation(BaselinePreparation {
            identity: identity.clone(),
            host: None,
            excluded_scopes: excluded,
        });

        let history = vec![AgentInstructionSource::baseline(
            identity,
            baseline_changes.into_values().collect(),
        )];
        assert!(visible_baseline_source(&history, &[]).is_some());

        // Edit existing file & add nested instruction
        provider.insert_file("/repo/pkg/AGENTS.md", "pkg rule v2", "v2");
        provider.insert_file("/repo/pkg/sub/AGENTS.md", "sub rule", "v1");

        let touched = file_path_from_tool_call("read", Some("  sub/mod.rs  "))
            .expect("read tool path extracted");
        assert_eq!(file_path_from_tool_call("bash", Some("sub/mod.rs")), None);

        let snap_provider = SnapshotProvider::with_fallback(&snapshot, &provider);
        let _ = snap_provider.stat("/home/user/.dsh/AGENTS.md");

        let batch = session
            .reconcile(
                &cfg,
                &provider,
                &provider,
                &ReconcileOptions {
                    cwd: "/repo/pkg",
                    project_root: Some("/repo"),
                    history: &history,
                    authority: &[],
                    scope_messages: &[],
                    touched_paths: &[touched],
                    include_baseline_scopes: true,
                    excluded_baseline_scopes: Some(&BTreeSet::new()),
                    hosts: None,
                    execution_host: None,
                },
            )
            .expect("reconcile succeeds")
            .expect("reconcile emits batch");

        assert!(batch.text.contains("Updated instructions from: pkg/AGENTS.md"));
        assert!(batch.text.contains("Additional instructions from: pkg/sub/AGENTS.md"));
        assert_eq!(batch.changes.len(), 2);
        session.apply_version_updates(&batch.version_updates);
        assert_eq!(session.reconciliation_count(), 1);

        // Group rollback when a sibling in the group becomes unavailable
        provider.insert_unavailable("/repo/pkg/AGENTS.local.md");
        provider.insert_file("/repo/pkg/AGENTS.md", "pkg rule v3", "v3");
        let rolled_back = session
            .reconcile(
                &cfg,
                &provider,
                &provider,
                &ReconcileOptions {
                    cwd: "/repo/pkg",
                    project_root: Some("/repo"),
                    history: &history,
                    authority: &[AgentInstructionSource::delta(batch.changes.clone())],
                    scope_messages: &[],
                    touched_paths: &[],
                    include_baseline_scopes: true,
                    excluded_baseline_scopes: None,
                    hosts: None,
                    execution_host: None,
                },
            )
            .expect("reconcile succeeds despite unavailable sibling");
        assert!(rolled_back.is_none());

        // Consuming close(self)
        let closed = session.close();
        assert!(closed.is_closed());
        assert_eq!(closed.reconciliation_count(), 2);
        assert_eq!(closed.cached_scope_count(), 0);
    }

    // --- Boundaries: Depth Cap, Overflow, Non-ASCII, Debug Redaction ---------

    #[test]
    fn boundaries_depth_caps_overflow_and_debug_redaction() {
        // Deep path > MAX_PATH_DEPTH never panics and is bounded
        let deep_cwd = format!(
            "/{}",
            (0..(MAX_PATH_DEPTH + 20))
                .map(|i| format!("d{i}"))
                .collect::<Vec<_>>()
                .join("/")
        );
        let chain = ancestor_chain("/", &deep_cwd);
        assert!(chain.len() <= MAX_PATH_DEPTH + 1);
        let empty_provider = InMemoryInstructionProvider::new();
        let root = find_project_root(&deep_cwd, &[".git".to_owned()], &empty_provider)
            .expect("deep walk terminates cleanly");
        assert_eq!(root, deep_cwd);

        // Overflow budget (usize::MAX) never panics in checked_mul(2)
        let files = vec![
            LoadedInstructionFile::new("/home/user/.dsh/AGENTS.md", "~/.dsh/AGENTS.md", "ug"),
            LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "proj"),
        ];
        let max_budget = render_agent_instructions(&files, usize::MAX, false);
        assert!(max_budget.text.contains("Instructions from: AGENTS.md"));

        // Truncate UTF-8 never panics at any byte index across CJK & astral emoji
        let s = "中文🚀规则";
        for cut in 0..=(s.len() + 4) {
            let sliced = truncate_utf8(s, cut);
            assert!(sliced.len() <= cut);
            assert!(s.starts_with(sliced));
        }

        // Manual Debug redacts secrets/paths/content/hosts everywhere
        let secret_path = "/SECRET_DIR_1122/AGENTS.md";
        let secret_body = "SECRET_INSTRUCTION_BODY_3344";
        let secret_host = "SECRET_HOST_5566";

        let loaded = LoadedInstructionFile::new(secret_path, secret_path, secret_body)
            .with_version("SECRET_VER_7788");
        let loaded_dbg = format!("{loaded:?}");
        assert!(!loaded_dbg.contains(secret_path));
        assert!(!loaded_dbg.contains(secret_body));
        assert!(!loaded_dbg.contains("SECRET_VER_7788"));

        let rendered = render_agent_instructions(&[loaded], 4_096, false);
        let rendered_dbg = format!("{rendered:?}");
        assert!(!rendered_dbg.contains(secret_body));
        assert!(!rendered_dbg.contains(secret_path));

        let hosts = InstructionHosts {
            user_global: secret_host.to_owned(),
            project: secret_host.to_owned(),
        };
        assert!(!format!("{hosts:?}").contains(secret_host));

        let homes = HomeRoots::with_os_home("/SECRET_HOME_9900");
        assert!(!format!("{homes:?}").contains("SECRET_HOME_9900"));

        let mut prov = InMemoryInstructionProvider::new();
        prov.insert_file(secret_path, secret_body, "v1");
        let prov_dbg = format!("{prov:?}");
        assert!(!prov_dbg.contains(secret_path));
        assert!(!prov_dbg.contains(secret_body));

        let snap_entry = ProjectSnapshotEntry::Loaded {
            version: "SECRET_VER".to_owned(),
            size: secret_body.len(),
            content: secret_body.to_owned(),
        };
        let entry_dbg = format!("{snap_entry:?}");
        assert!(!entry_dbg.contains(secret_body));
        assert!(!entry_dbg.contains("SECRET_VER"));

        let sess = InstructionSessionState::new();
        assert!(format!("{sess:?}").contains("cached_scope_count"));
        let _ = sess.close();

        // Double-slash dirname edge case & replacement empty baseline
        assert_eq!(paths::posix_dirname("//a"), "/");
        let empty_replacement = render_agent_instructions(&[], 4_096, true);
        assert!(empty_replacement
            .text
            .contains(EMPTY_REPLACEMENT_AGENT_INSTRUCTIONS_INTRO));
    }

    #[test]
    fn dedup_and_host_switch_reset_behave_per_upstream() {
        // Identical content in different candidate groups is NOT collapsed
        let files = vec![
            LoadedInstructionFile::new("/home/user/.dsh/AGENTS.md", "~/.dsh/AGENTS.md", "rule\n"),
            LoadedInstructionFile::new(
                "/home/user/.agents/AGENTS.md",
                "~/.agents/AGENTS.md",
                "  rule  ",
            ),
            LoadedInstructionFile::new("/repo/AGENTS.md", "AGENTS.md", "rule"),
            LoadedInstructionFile::new("/repo/CLAUDE.md", "CLAUDE.md", "\trule\n"),
            LoadedInstructionFile::new("/repo/pkg/AGENTS.md", "pkg/AGENTS.md", "rule"),
        ];
        let kept = dedup_instruction_files_by_candidate_group(&files);
        let paths: Vec<&str> = kept.iter().map(|f| f.display_path.as_str()).collect();
        assert_eq!(paths, vec!["~/.dsh/AGENTS.md", "AGENTS.md", "pkg/AGENTS.md"]);

        // Host switch clears cached preparation and versions
        let mut sess = InstructionSessionState::new();
        sess.set_preparation(BaselinePreparation {
            identity: "id-1".to_owned(),
            host: Some("host-a".to_owned()),
            excluded_scopes: BTreeSet::new(),
        });
        let mut versions = BTreeMap::new();
        versions.insert(
            candidate_scope_key(".", "AGENTS.md"),
            InstructionVersionState {
                path: "AGENTS.md".to_owned(),
                version: "v1".to_owned(),
                digest: "d1".to_owned(),
                trimmed_digest: "td1".to_owned(),
            },
        );
        sess.seed_versions(versions);
        assert_eq!(sess.cached_scope_count(), 1);
        sess.reset_if_host_changed(Some("host-a"));
        assert_eq!(sess.cached_scope_count(), 1);
        sess.reset_if_host_changed(Some("host-b"));
        assert_eq!(sess.cached_scope_count(), 0);
        assert!(sess.preparation().is_none());
        let _ = sess.close();
    }
}
