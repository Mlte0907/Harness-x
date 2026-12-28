//! `harness-working-directory-context` — Pure-`std` DeepSeek working-directory validation,
//! execution-host policy directory selection, literal context formatting, visibility gating, and
//! prompt-assembly reconciliation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/working-directory-context/src/index.ts:1-75`
//!     (`name`, `inject`, `Config`, `CONTEXT`, `text`, scoped `required: false` guard, lifecycle
//!     abort with `WORKING_DIRECTORY_UNAVAILABLE`, `system-prompt/assemble` reconciliation)
//!   - `upstream/dsh/packages/core/system-prompt/src/index.ts:233`
//!     (`CONTEXT_ORDERS.WORKING_DIRECTORY = 100`)
//!   - `upstream/dsh/packages/session/working-directory/src/error.ts:12-16`
//!     (`WORKING_DIRECTORY_INVALID`, `WORKING_DIRECTORY_UNAVAILABLE`)
//!   - `upstream/dsh/packages/session/working-directory/src/types.ts:9-14`
//!     (`WorkingDirectoryHost`)
//!   - `upstream/dsh/packages/context/working-directory-context/tests/working-directory-context.spec.ts:1-192`
//!   - `upstream/dsh/packages/context/working-directory-context/tests/loader-composition.spec.ts:1-114`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `WorkingDirectoryContextErrorCode`,
//!     `ExecHostSwitchPolicy`, `WorkingDirectoryContextLifecycle`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/process/env/clock/Cordis I/O; caller injects `session_cwd`, optional
//!     `WorkingDirectoryHost`, and `ExecHostSwitchPolicy`)
//!   - `upstream/blood-guide/traps.txt:19-28` (path byte & component depth caps, assembly count
//!     cap, checked arithmetic, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; raw working directory paths, host IDs, and
//!     formatted context text redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch18.yaml`)**:
//!   - Live `ctx.workingDirectory.ensure` / `ctx.fs` directory probing/recovery, `ctx.systemPrompt`
//!     registration, and Cordis `system-prompt/assemble` hook wiring are deferred to the host-wiring
//!     batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod context;
pub mod error;

pub use context::{
    format_working_directory_line, reconcile_assembly_contexts, resolve_context_order,
    select_effective_directory, should_include_context, should_install_validation_listener,
    validate_cwd, validate_host, ExecHostSwitchPolicy, RuntimeContextEntry,
    WorkingDirectoryContextConfig, WorkingDirectoryContextLifecycle, WorkingDirectoryHost,
    CONTEXT_NAME, CONTEXT_ORDER, CONTEXT_ORDER_NAME, INJECT_SERVICES, MAX_ASSEMBLY_CONTEXTS,
    MAX_CONFIG_KEYS, MAX_CWD_BYTES, MAX_HOST_ID_BYTES, MAX_PATH_DEPTH, PLUGIN_NAME,
};
pub use error::{
    WorkingDirectoryContextError, WorkingDirectoryContextErrorCode,
    WORKING_DIRECTORY_CONTEXT_ERROR_CODES,
};

/// `harness-working-directory-context` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid,
            WorkingDirectoryContextErrorCode::WorkingDirectoryUnavailable,
            WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput,
        ];
        assert_eq!(WORKING_DIRECTORY_CONTEXT_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes
            .into_iter()
            .zip(WORKING_DIRECTORY_CONTEXT_ERROR_CODES.iter())
        {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(
                WorkingDirectoryContextErrorCode::parse(wire),
                Some(variant)
            );
        }
        assert_eq!(WorkingDirectoryContextErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn host_policy_selection_formatting_and_reconciliation_match_upstream_spec() {
        assert_eq!(PLUGIN_NAME, "working-directory-context");
        assert_eq!(INJECT_SERVICES, ["systemPrompt", "workingDirectory"]);
        assert_eq!(
            resolve_context_order("WORKING_DIRECTORY").expect("order"),
            100
        );

        let host = WorkingDirectoryHost::new("build", "/srv/app").expect("host");

        // 4-case host selection matrix (working-directory-context.spec.ts:154-169)
        assert_eq!(
            select_effective_directory("/local", Some(&host), ExecHostSwitchPolicy::CannotSwitch)
                .expect("cannot switch with host"),
            "/srv/app"
        );
        assert_eq!(
            select_effective_directory("/local", Some(&host), ExecHostSwitchPolicy::CanSwitch)
                .expect("can switch with host"),
            "/local"
        );
        assert_eq!(
            select_effective_directory("/local", None, ExecHostSwitchPolicy::CannotSwitch)
                .expect("cannot switch local"),
            "/local"
        );
        assert_eq!(
            select_effective_directory("/local", Some(&host), ExecHostSwitchPolicy::Unavailable)
                .expect("no policy service"),
            "/local"
        );

        // Literal variable-looking path preserved without interpolation (spec.ts:99-111)
        let tricky = "/tmp/root/{{project}}-{{unknown}}-{{malformed-name}}";
        let line = format_working_directory_line(tricky).expect("tricky");
        assert_eq!(
            line,
            "Current working directory: \"/tmp/root/{{project}}-{{unknown}}-{{malformed-name}}\"."
        );

        // Reconcile restores removed entry at index 0 with interpolate=false (spec.ts:86-97)
        let restored = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Active,
            &[],
            true,
            tricky,
        )
        .expect("restored");
        assert_eq!(
            restored,
            vec![RuntimeContextEntry {
                name: CONTEXT_NAME.to_owned(),
                text: line.clone(),
                interpolate: false,
            }]
        );

        // Reconcile overwrites replaced/outdated entry and resets interpolate=false
        let replaced = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Active,
            &[RuntimeContextEntry {
                name: CONTEXT_NAME.to_owned(),
                text: "outdated directory".to_owned(),
                interpolate: true,
            }],
            true,
            tricky,
        )
        .expect("replaced");
        assert_eq!(replaced, restored);

        // No agent leaves contexts untouched (spec.ts:83)
        let untouched = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Disposed,
            &[],
            false,
            tricky,
        )
        .expect("no agent skips disposal check");
        assert!(untouched.is_empty());

        // Disposed lifecycle rejects active assembly with WORKING_DIRECTORY_UNAVAILABLE (spec.ts:179-191)
        let disposed_err = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Disposed,
            &[],
            true,
            "/local",
        )
        .expect_err("disposed must fail");
        assert_eq!(
            disposed_err.code,
            WorkingDirectoryContextErrorCode::WorkingDirectoryUnavailable
        );
        assert_eq!(disposed_err.message, "working-directory context disposed");

        // Scope validation & visibility gates (spec.ts:43-72)
        let host_opt = WorkingDirectoryContextConfig::from_raw(Some(false));
        let host_req = WorkingDirectoryContextConfig::default();
        assert!(should_install_validation_listener(&host_opt, false));
        assert!(!should_install_validation_listener(&host_opt, true));
        assert!(should_install_validation_listener(&host_req, true));

        assert!(!should_include_context(&host_opt, false, true));
        assert!(should_include_context(&host_opt, true, true));
        assert!(should_include_context(&host_req, false, true));
        assert!(!should_include_context(&host_req, true, false));
    }

    #[test]
    fn boundaries_config_depth_non_ascii_windows_and_debug_redaction() {
        // Config keys validation fail-closed
        assert!(WorkingDirectoryContextConfig::validate_raw_keys(&[]).is_ok());
        assert!(WorkingDirectoryContextConfig::validate_raw_keys(&["required"]).is_ok());
        let bad_key_err = WorkingDirectoryContextConfig::validate_raw_keys(&["SECRET_KEY"])
            .expect_err("unknown key");
        assert_eq!(
            bad_key_err.code,
            WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid
        );
        assert!(!bad_key_err.to_string().contains("SECRET_KEY"));

        // Invalid CWDs: empty, relative, NUL, overlong, over-deep
        for bad_cwd in [
            "",
            "relative/dir",
            ".",
            "../escape",
            "/bad\0path",
            &format!("/{}", "a".repeat(MAX_CWD_BYTES)),
            &"/d".repeat(MAX_PATH_DEPTH + 1),
        ] {
            assert_eq!(
                validate_cwd(bad_cwd).err().map(|e| e.code),
                Some(WorkingDirectoryContextErrorCode::WorkingDirectoryInvalid)
            );
        }

        // Valid non-ASCII POSIX & Windows paths formatted safely
        assert_eq!(
            format_working_directory_line("/工作目录/项目\"1\"").expect("utf8"),
            "Current working directory: \"/工作目录/项目\\\"1\\\"\"."
        );
        assert_eq!(
            format_working_directory_line("C:\\Users\\dev").expect("win"),
            "Current working directory: \"C:\\\\Users\\\\dev\"."
        );
        assert_eq!(
            format_working_directory_line("\\\\server\\share").expect("unc"),
            "Current working directory: \"\\\\\\\\server\\\\share\"."
        );

        // Over-cap assembly contexts rejected fail-closed
        let full: Vec<RuntimeContextEntry> = (0..MAX_ASSEMBLY_CONTEXTS)
            .map(|i| RuntimeContextEntry {
                name: format!("ctx:{i}"),
                text: "x".to_owned(),
                interpolate: false,
            })
            .collect();
        assert_eq!(
            reconcile_assembly_contexts(
                WorkingDirectoryContextLifecycle::Active,
                &full,
                true,
                "/local"
            )
            .err()
            .map(|e| e.code),
            Some(WorkingDirectoryContextErrorCode::WorkingDirectoryContextInvalidInput)
        );

        // Debug redacts raw paths, host IDs, and context text
        let secret_host = WorkingDirectoryHost::new("SECRET_HOST_42", "/secret/path/99").expect("h");
        let host_dbg = format!("{secret_host:?}");
        assert!(!host_dbg.contains("SECRET_HOST_42"));
        assert!(!host_dbg.contains("/secret/path/99"));

        let entry = RuntimeContextEntry {
            name: CONTEXT_NAME.to_owned(),
            text: "Current working directory: \"/secret/path/99\".".to_owned(),
            interpolate: false,
        };
        assert!(!format!("{entry:?}").contains("/secret/path/99"));

        // Error messages never echo raw paths
        let err = validate_cwd("SECRET_REL_PATH_77").expect_err("rel");
        assert!(!err.to_string().contains("SECRET_REL_PATH_77"));

        // Reconcile unshifts at index 0 before other contexts, or updates in place without duplicating
        let other = RuntimeContextEntry {
            name: "sandbox:policy".to_owned(),
            text: "sandbox".to_owned(),
            interpolate: false,
        };
        let unshifted = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Active,
            std::slice::from_ref(&other),
            true,
            "/work",
        )
        .expect("unshift");
        assert_eq!(unshifted.len(), 2);
        assert_eq!(unshifted[0].name, CONTEXT_NAME);
        assert_eq!(unshifted[1], other);

        let updated = reconcile_assembly_contexts(
            WorkingDirectoryContextLifecycle::Active,
            &[
                other.clone(),
                RuntimeContextEntry {
                    name: CONTEXT_NAME.to_owned(),
                    text: "stale".to_owned(),
                    interpolate: true,
                },
            ],
            true,
            "/moved",
        )
        .expect("in-place");
        assert_eq!(updated.len(), 2);
        assert_eq!(updated[0], other);
        assert_eq!(updated[1].name, CONTEXT_NAME);
        assert_eq!(updated[1].text, "Current working directory: \"/moved\".");
        assert!(!updated[1].interpolate);
    }
}
