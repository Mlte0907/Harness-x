//! `harness-tool-present` — Pure-`std` DeepSeek `present` tool parameter validation, schema
//! construction, deliverable entry projection, pending-delivery settlement, and result rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/tool-present/src/types.ts:1-17`
//!     (`PresentedFile`, `'deliverables/presented'` Session event payload)
//!   - `upstream/dsh/packages/deliverables/tool-present/src/index.ts:1-110`
//!     (`name`, `Config`, `inject`, `apply`, tool schema, `output.render`, `execute` validation
//!     & two-step `lstat`/`stat` regular-file checks, `pending` settlement on `tools/result`)
//!   - `upstream/dsh/packages/deliverables/tool-present/README.md:30`
//!     (`FS_PERMISSION_DENIED` provider-denied path error code)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/deliverables/tool-present/tests/present.spec.ts:1-223`
//!     - `upstream/dsh/packages/deliverables/tool-present/tests/built-errors.e2e.ts:1-68`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ToolPresentErrorCode`, `FsEntryType`,
//!     `FsProbeOutcome`, `RenderedTextBlock`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     FS/Net/Process/Env/Clock/Cordis I/O; filesystem probe outcomes and turn boundaries are
//!     caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON via `harness-types`, checked render
//!     size arithmetic, path/description/count/pending DoS caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`ToolPresentError`]; file paths, descriptions,
//!     call IDs, and rendered lines are redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch24.yaml`)**:
//!   - Cordis plugin `apply()`, `ctx.tools.register()`, live `ctx.fs.{lstat,resolve,stat,processPath}`,
//!     `ctx.workingDirectory.ensure()`, `ctx.agents.turnBoundaryOf()`, and `tools/result` ->
//!     `session.append('deliverables/presented')` live wiring are deferred to the host-wiring batch.
//!   - Consistent with upstream `present.spec.ts:188-198`, `present` accepts absolute paths and
//!     relative paths outside the Session directory (access control is enforced by the host FS
//!     provider via [`FsProbeOutcome::PermissionDenied`]); this crate enforces NUL-free, non-empty,
//!     and byte-bounded paths/descriptions plus Bar v2 structural caps (`MAX_FILES_CONFIG_CAP`,
//!     `MAX_PATH_BYTES`, `MAX_DESCRIPTION_BYTES`, `MAX_RENDER_BYTES`, `MAX_PENDING_DELIVERIES`).

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod types;

pub use error::{ToolPresentError, ToolPresentErrorCode, TOOL_PRESENT_ERROR_CODES};
pub use types::{
    build_tool_schema, parse_present_args_json, project_deliverables, render_present_output_json,
    render_present_result, validate_execution_context, validate_present_args, FsEntryType,
    FsProbeOutcome, PendingDeliveryTracker, PresentExecutionContext, PresentToolArgs,
    PresentToolConfig, PresentToolOutput, PresentToolSchema, PresentedEvent, PresentedFile,
    RenderedTextBlock, DEFAULT_MAX_FILES, DESCRIPTION_PARAM_DESCRIPTION, EVENT_TYPE_PRESENTED,
    FILES_PARAM_DESCRIPTION, INJECT_SERVICES, JS_MAX_SAFE_INTEGER, MAX_DESCRIPTION_BYTES,
    MAX_FILES_CONFIG_CAP, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_PATH_BYTES,
    MAX_PENDING_DELIVERIES, MAX_RENDER_BYTES, PATH_PARAM_DESCRIPTION, PLUGIN_NAME,
    RECOMMENDED_MAX_FILES, TOOL_DESCRIPTION, TOOL_NAME,
};

/// `harness-tool-present` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use harness_types::{parse_json_with_limits, JsonLimits, ToolCallId};

    use super::*;

    fn call_id(s: &str) -> ToolCallId {
        ToolCallId::new(s).expect("valid tool call id")
    }

    fn regular_probe(resolved: &str) -> FsProbeOutcome {
        FsProbeOutcome::Probed {
            lstat_type: Some(FsEntryType::File),
            resolved_process_path: resolved.to_owned(),
            stat_type: Some(FsEntryType::File),
        }
    }

    #[test]
    fn declared_caps_constants_error_codes_and_schema_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(PLUGIN_NAME, "tool-present");
        assert_eq!(TOOL_NAME, "present");
        assert_eq!(EVENT_TYPE_PRESENTED, "deliverables/presented");
        assert_eq!(
            INJECT_SERVICES,
            ["tools", "fs", "agents", "workingDirectory"]
        );
        assert_eq!(DEFAULT_MAX_FILES, 8);
        assert_eq!(RECOMMENDED_MAX_FILES, 4);

        assert_eq!(TOOL_PRESENT_ERROR_CODES.len(), 7);
        for &wire in TOOL_PRESENT_ERROR_CODES {
            let parsed = ToolPresentErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(ToolPresentErrorCode::parse("UNKNOWN"), None);

        let schema = build_tool_schema();
        assert_eq!(schema.name, "present");
        assert_eq!(schema.description, TOOL_DESCRIPTION);
        let params = schema.parameters.as_object().expect("params obj");
        assert_eq!(params["additionalProperties"].as_bool(), Some(false));
        let files_prop = params["properties"].as_object().unwrap()["files"]
            .as_object()
            .unwrap();
        assert_eq!(
            files_prop["description"].as_str(),
            Some(FILES_PARAM_DESCRIPTION)
        );
        let item_props = files_prop["items"].as_object().unwrap()["properties"]
            .as_object()
            .unwrap();
        assert_eq!(
            item_props["path"].as_object().unwrap()["description"].as_str(),
            Some(PATH_PARAM_DESCRIPTION)
        );
        assert_eq!(
            item_props["description"].as_object().unwrap()["description"].as_str(),
            Some(DESCRIPTION_PARAM_DESCRIPTION)
        );
    }

    #[test]
    fn config_validation_matches_upstream_spec() {
        assert_eq!(PresentToolConfig::default().max_files, 8);
        assert_eq!(PresentToolConfig::new(2).unwrap().max_files, 2);
        assert_eq!(PresentToolConfig::from_raw_f64(4.0).unwrap().max_files, 4);

        // present.spec.ts:163-169
        for bad in [0.0, -1.0, 1.5, f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
            let err = PresentToolConfig::from_raw_f64(bad).unwrap_err();
            assert_eq!(err.code, ToolPresentErrorCode::InvalidConfig);
            assert!(err.message.contains("positive integer maxFiles"));
        }
        assert_eq!(
            PresentToolConfig::new(0).unwrap_err().code,
            ToolPresentErrorCode::InvalidConfig
        );
        assert_eq!(
            PresentToolConfig::new(MAX_FILES_CONFIG_CAP + 1)
                .unwrap_err()
                .code,
            ToolPresentErrorCode::InvalidConfig
        );
    }

    #[test]
    fn projection_rendering_and_pending_tracker_match_upstream_spec() {
        // Non-ASCII filename with description (present.spec.ts:78-91)
        let cfg = PresentToolConfig::new(2).unwrap();
        let args = parse_present_args_json(
            r#"{"files":[{"path":"报告.docx","description":"Report"}]}"#,
        )
        .unwrap();
        let out = project_deliverables(
            &cfg,
            &PresentExecutionContext::open(1),
            &args,
            &[regular_probe("/real/root/报告.docx")],
        )
        .unwrap();
        assert_eq!(out.turn, 1);
        assert_eq!(
            out.files,
            vec![PresentedFile::new("/real/root/报告.docx").with_description("Report")]
        );

        let rendered = render_present_result(&out).unwrap();
        assert_eq!(
            rendered,
            vec![RenderedTextBlock::Text(
                "Presented /real/root/报告.docx".to_owned()
            )]
        );

        let json = render_present_output_json(&out).unwrap();
        let parsed = parse_json_with_limits(&json, JsonLimits::default()).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj["turn"].as_i64(), Some(1));
        assert_eq!(
            obj["files"].as_array().unwrap()[0].as_object().unwrap()["path"].as_str(),
            Some("/real/root/报告.docx")
        );

        // Multiple files rendered newline-separated & external paths allowed (present.spec.ts:188-198)
        let multi_args = PresentToolArgs {
            files: vec![
                PresentedFile::new("/tmp/ext/report.txt"),
                PresentedFile::new("../ext/report.txt"),
            ],
        };
        let multi_out = project_deliverables(
            &cfg,
            &PresentExecutionContext::open(2),
            &multi_args,
            &[
                regular_probe("/private/tmp/ext/report.txt"),
                regular_probe("/private/tmp/ext/report.txt"),
            ],
        )
        .unwrap();
        assert_eq!(
            render_present_result(&multi_out).unwrap(),
            vec![RenderedTextBlock::Text(
                "Presented /private/tmp/ext/report.txt\nPresented /private/tmp/ext/report.txt"
                    .to_owned()
            )]
        );

        // Pending delivery tracker: commits once on success, skips error/untracked (present.spec.ts:94-132)
        let mut tracker = PendingDeliveryTracker::new();
        let c1 = call_id("call-1");
        let c2 = call_id("call-2");
        let c_foreign = call_id("call-foreign");
        tracker.stage(&c1, out.clone()).unwrap();
        tracker.stage(&c2, multi_out).unwrap();
        assert_eq!(tracker.len(), 2);

        // Foreign call (scoped replacement tool) emits nothing
        assert!(tracker.settle(&c_foreign, false).is_none());
        // Post-execute blocked (is_error = true) emits nothing and removes pending entry
        assert!(tracker.settle(&c2, true).is_none());
        assert!(tracker.settle(&c2, false).is_none());
        // Successful final result emits once
        let ev = tracker.settle(&c1, false).expect("event emitted");
        assert_eq!(ev.turn, 1);
        assert_eq!(ev.call_id, c1);
        assert_eq!(ev.files, out.files);
        assert!(tracker.settle(&c1, false).is_none());
        assert!(tracker.is_empty());
    }

    #[test]
    fn context_args_and_fs_probe_rejections_match_upstream_spec() {
        let cfg = PresentToolConfig::new(2).unwrap();
        let valid_args = PresentToolArgs {
            files: vec![PresentedFile::new("a")],
        };

        // Missing agent / closed turn / missing workspace (present.spec.ts:171-185)
        for bad_ctx in [
            PresentExecutionContext {
                has_agent: false,
                open_turn: Some(1),
                has_workspace: true,
            },
            PresentExecutionContext {
                has_agent: true,
                open_turn: None,
                has_workspace: true,
            },
            PresentExecutionContext {
                has_agent: true,
                open_turn: Some(1),
                has_workspace: false,
            },
        ] {
            assert_eq!(
                project_deliverables(&cfg, &bad_ctx, &valid_args, &[regular_probe("/a")])
                    .unwrap_err()
                    .code,
                ToolPresentErrorCode::ToolContextUnavailable
            );
        }

        let open = PresentExecutionContext::open(1);

        // Empty list, blank path, excessive count (present.spec.ts:135-157)
        assert_eq!(
            project_deliverables(&cfg, &open, &PresentToolArgs { files: vec![] }, &[])
                .unwrap_err()
                .code,
            ToolPresentErrorCode::InvalidArgs
        );
        assert_eq!(
            project_deliverables(
                &cfg,
                &open,
                &PresentToolArgs {
                    files: vec![PresentedFile::new("   ")],
                },
                &[regular_probe("/x")],
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::InvalidArgs
        );
        assert_eq!(
            project_deliverables(
                &cfg,
                &open,
                &PresentToolArgs {
                    files: vec![
                        PresentedFile::new("a"),
                        PresentedFile::new("b"),
                        PresentedFile::new("c"),
                    ],
                },
                &[
                    regular_probe("/a"),
                    regular_probe("/b"),
                    regular_probe("/c"),
                ],
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::InvalidArgs
        );

        // Non-string path in JSON (built-errors.e2e.ts:46) & extra properties
        for bad_json in [
            r#"{"files":[{"path":42}]}"#,
            r#"{"files":[{"path":"a","extra":1}]}"#,
            r#"{"files":[{"path":"a","description":123}]}"#,
            r#"{"files":"not-array"}"#,
            r#"{"other":1}"#,
            r#"{}"#,
            "",
        ] {
            assert_eq!(
                parse_present_args_json(bad_json).unwrap_err().code,
                ToolPresentErrorCode::InvalidArgs,
                "expected InvalidArgs for {bad_json}"
            );
        }

        // FS errors: missing, directory, final symlink, TOCTOU directory replacement, permission denied
        // (present.spec.ts:144-146, 200-217; README.md:30)
        assert_eq!(
            project_deliverables(
                &cfg,
                &open,
                &valid_args,
                &[FsProbeOutcome::Probed {
                    lstat_type: None,
                    resolved_process_path: "/missing".to_owned(),
                    stat_type: None,
                }],
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::FsNotFound
        );
        assert_eq!(
            project_deliverables(
                &cfg,
                &open,
                &valid_args,
                &[FsProbeOutcome::Probed {
                    lstat_type: Some(FsEntryType::Symlink),
                    resolved_process_path: "/real/source".to_owned(),
                    stat_type: Some(FsEntryType::File),
                }],
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::FsNotRegularFile
        );
        assert_eq!(
            project_deliverables(
                &cfg,
                &open,
                &valid_args,
                &[FsProbeOutcome::Probed {
                    lstat_type: Some(FsEntryType::File),
                    resolved_process_path: "/real/replaced".to_owned(),
                    stat_type: Some(FsEntryType::Directory),
                }],
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::FsNotRegularFile
        );
        assert_eq!(
            project_deliverables(&cfg, &open, &valid_args, &[FsProbeOutcome::PermissionDenied])
                .unwrap_err()
                .code,
            ToolPresentErrorCode::FsPermissionDenied
        );
    }

    #[test]
    fn boundaries_limits_nul_deep_json_and_debug_redaction() {
        // Deep JSON and overlong path/description fail closed without panic
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1)
        );
        assert_eq!(
            parse_present_args_json(&deep).unwrap_err().code,
            ToolPresentErrorCode::LimitExceeded
        );
        let overlong_path = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(
            validate_present_args(
                &PresentToolConfig::default(),
                &PresentToolArgs {
                    files: vec![PresentedFile::new(overlong_path)],
                }
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::LimitExceeded
        );
        let overlong_desc = "b".repeat(MAX_DESCRIPTION_BYTES + 1);
        assert_eq!(
            validate_present_args(
                &PresentToolConfig::default(),
                &PresentToolArgs {
                    files: vec![PresentedFile::new("ok.txt").with_description(overlong_desc)],
                }
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::LimitExceeded
        );
        assert_eq!(
            validate_present_args(
                &PresentToolConfig::default(),
                &PresentToolArgs {
                    files: vec![PresentedFile::new("bad\0path")],
                }
            )
            .unwrap_err()
            .code,
            ToolPresentErrorCode::InvalidArgs
        );

        // Render byte cap
        let huge_files = vec![PresentedFile::new("x".repeat(MAX_PATH_BYTES)); 70];
        assert_eq!(
            render_present_result(&PresentToolOutput {
                turn: 1,
                files: huge_files,
            })
            .unwrap_err()
            .code,
            ToolPresentErrorCode::LimitExceeded
        );

        // Pending tracker capacity cap
        let mut tracker = PendingDeliveryTracker::new();
        let sample_out = PresentToolOutput {
            turn: 1,
            files: vec![PresentedFile::new("/ok")],
        };
        for i in 0..MAX_PENDING_DELIVERIES {
            tracker
                .stage(&call_id(&format!("c-{i}")), sample_out.clone())
                .unwrap();
        }
        assert_eq!(
            tracker
                .stage(&call_id("c-overflow"), sample_out)
                .unwrap_err()
                .code,
            ToolPresentErrorCode::LimitExceeded
        );

        // Full Debug redaction across all public types
        let file = PresentedFile::new("/secret/SECRET_PATH_01.pdf")
            .with_description("SECRET_DESC_02");
        let args = PresentToolArgs {
            files: vec![file.clone()],
        };
        let probe = FsProbeOutcome::Probed {
            lstat_type: Some(FsEntryType::File),
            resolved_process_path: "/secret/SECRET_RESOLVED_03.pdf".to_owned(),
            stat_type: Some(FsEntryType::File),
        };
        let output = PresentToolOutput {
            turn: 7,
            files: vec![file.clone()],
        };
        let event = PresentedEvent {
            turn: 7,
            call_id: call_id("SECRET_CALL_04"),
            files: vec![file.clone()],
        };
        let block = RenderedTextBlock::Text("Presented /secret/SECRET_RENDER_05.pdf".to_owned());
        let err = ToolPresentError::new(
            ToolPresentErrorCode::FsNotFound,
            "SECRET_ERR_MSG_06",
            "expected",
            "found",
            "test",
            "hint",
        );
        let dbg = format!("{file:?} {args:?} {probe:?} {output:?} {event:?} {block:?} {err:?}");
        for secret in [
            "SECRET_PATH_01",
            "SECRET_DESC_02",
            "SECRET_RESOLVED_03",
            "SECRET_CALL_04",
            "SECRET_RENDER_05",
            "SECRET_ERR_MSG_06",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }
}
