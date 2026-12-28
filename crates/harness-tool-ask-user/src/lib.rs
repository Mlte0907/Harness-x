//! `harness-tool-ask-user` — Pure-`std` DeepSeek `ask_user_question` tool parameter validation,
//! schema construction, timed-wait execution planning (reusing `harness-user-questions`), and
//! JSON result rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/index.ts:1-121`
//!     (`Config`, `name`, legacy `ask_user_question` schema, `render`, `execute`)
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/timed.ts:1-213`
//!     (`validateTimeout`, `validateQuestionIds`, `skippedAnswerGuidance`, `pendingNotice`,
//!     `questionRequest`, `answerResult`, `registerTimedAskUser`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/tool-ask-user/tests/tool-ask-user.spec.ts:1-718`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure tool logic declares zero host capabilities)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (zero FS/Net/Process/Env/Clock/timer/Cordis I/O; timestamps `now_ms: u64` are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON via `harness-types`, checked
//!     `timeout_secs * 1000` multiplication, zero duplicated wait state machine, zero panics)
//!   - `AGENTS.md` §6 (structured five-field [`ToolAskUserError`]; questions, options, answers,
//!     custom text, call IDs, and rendered JSON are redacted in `Debug`)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch23.yaml`)**:
//!   - Cordis plugin `apply()`, `ctx.tools.register()`, live `ctx.userQuestions.ask` /
//!     `askTimed` dispatch, and host timers are deferred to the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod schema;
pub mod timed;
pub mod types;

pub use error::{ToolAskUserError, ToolAskUserErrorCode, TOOL_ASK_USER_ERROR_CODES};
pub use schema::{
    build_tool_schema, parse_tool_args_json, to_service_questions, validate_question_ids,
    validate_timeout_f64, validate_timeout_secs,
};
pub use timed::{
    output_from_answer, output_from_timed_result, pending_output, plan_execution,
    render_content_blocks, render_output_json, DispatchPlan, TimedAskSession,
};
pub use types::{
    AskUserQuestionAnswer, AskUserQuestionAnswerItem, AskUserQuestionItem, AskUserQuestionOption,
    AskUserToolConfig, AskUserToolMode, CallerAttestation, ExecutionContext, RenderedTextBlock,
    TimedUserQuestionResult, ToolAnswerItem, ToolAskUserArgs, ToolAskUserOutput,
    ToolQuestionInput, ToolQuestionOption, ToolSchemaDescriptor, ASK_USER_QUESTION_TOOL,
    DEFAULT_TIMEOUT_SECS, INDEFINITE_TIMEOUT_SECS, LEGACY_DESCRIPTION, MAX_JSON_BYTES,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH,
    MAX_TEXT_FIELD_BYTES, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, PENDING_NOTICE, PLUGIN_NAME,
    SKIPPED_ANSWER_GUIDANCE, TIMED_DESCRIPTION, TIMED_WAIT_PARAMETER, TOOL_HOST, TOOL_NAME,
};

/// `harness-tool-ask-user` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use harness_types::{parse_json_with_limits, JsonLimits, ToolCallId};
    use harness_user_questions::{
        answer_batch_of, fold_user_questions, is_timed_ask_user_question_schema, ContentTextBlock,
        ToolSchemaHeader, UserQuestionErrorCode, UserQuestionProjectionEvent, UserQuestionState,
    };

    use super::*;

    fn call_id(s: &str) -> ToolCallId {
        ToolCallId::new(s).unwrap()
    }

    #[test]
    fn declared_caps_constants_modes_and_schemas_match_upstream_spec() {
        assert!(declared_caps().is_empty());
        assert_eq!(PLUGIN_NAME, "tool-ask-user");
        assert_eq!(TOOL_NAME, "ask_user_question");
        assert_eq!(TOOL_HOST, "independent");
        assert_eq!(DEFAULT_TIMEOUT_SECS, 120);
        assert_eq!(INDEFINITE_TIMEOUT_SECS, -1);
        assert_eq!(MIN_TIMEOUT_SECS, 1);
        assert_eq!(MAX_TIMEOUT_SECS, 2_147_483);

        assert_eq!(AskUserToolMode::parse("legacy"), Some(AskUserToolMode::Legacy));
        assert_eq!(AskUserToolMode::parse("timed"), Some(AskUserToolMode::Timed));
        assert_eq!(AskUserToolMode::parse("other"), None);

        assert_eq!(TOOL_ASK_USER_ERROR_CODES.len(), 5);
        for &wire in TOOL_ASK_USER_ERROR_CODES {
            let parsed = ToolAskUserErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(ToolAskUserErrorCode::parse("UNKNOWN"), None);

        // Legacy schema is NOT recognized as timed by harness-user-questions projection
        let legacy_schema = build_tool_schema(&AskUserToolConfig::default()).unwrap();
        assert_eq!(legacy_schema.description, LEGACY_DESCRIPTION);
        assert!(!is_timed_ask_user_question_schema(
            legacy_schema.name,
            &legacy_schema.parameters
        ));

        // Timed schema IS recognized as timed and interpolates default timeout
        let timed_schema = build_tool_schema(&AskUserToolConfig::timed(45)).unwrap();
        assert_eq!(timed_schema.description, TIMED_DESCRIPTION);
        assert!(is_timed_ask_user_question_schema(
            timed_schema.name,
            &timed_schema.parameters
        ));
        let timeout_desc = timed_schema
            .parameters
            .as_object()
            .unwrap()["properties"]
            .as_object()
            .unwrap()["timeout"]
            .as_object()
            .unwrap()["description"]
            .as_str()
            .unwrap();
        assert!(timeout_desc.contains("Wait seconds for the entire batch (default 45)"));
        assert!(!timeout_desc.contains("(default 120)"));
    }

    #[test]
    fn argument_parsing_validation_planning_and_error_propagation_match_upstream_spec() {
        // Parse detailed arguments including options, header, multi_select, timeout
        let args = parse_tool_args_json(
            r#"{"questions":[{"id":"pkg","question":"Which package manager?","header":"Setup","options":[{"label":"pnpm (Recommended)","description":"Workspace default."},{"label":"npm"}],"multi_select":false}],"timeout":30}"#,
        )
        .unwrap();
        assert_eq!(args.timeout_secs, Some(30));
        assert_eq!(args.questions.len(), 1);
        assert_eq!(args.questions[0].header.as_deref(), Some("Setup"));

        // Legacy plan leaves wait = None
        let legacy_plan = plan_execution(
            &AskUserToolConfig::legacy(),
            &args,
            &ExecutionContext::new(call_id("ask-legacy"), None),
        )
        .unwrap();
        assert!(matches!(
            legacy_plan,
            DispatchPlan::BlockingLegacy { ref request }
                if request.wait.is_none() && request.questions[0].multi_select == Some(false)
        ));

        // Timed path with positive timeout requires a live agent (spec.ts:579)
        let no_agent_err = plan_execution(
            &AskUserToolConfig::timed(DEFAULT_TIMEOUT_SECS),
            &args,
            &ExecutionContext::new(call_id("ask-no-agent"), None),
        )
        .unwrap_err();
        assert_eq!(no_agent_err.code, ToolAskUserErrorCode::ToolContextUnavailable);

        // Timed path with live root agent produces TimedForeground with timeout_ms = 30_000
        let timed_plan = plan_execution(
            &AskUserToolConfig::timed(DEFAULT_TIMEOUT_SECS),
            &args,
            &ExecutionContext::new(call_id("ask-timed"), Some(CallerAttestation::LiveRoot)),
        )
        .unwrap();
        assert!(matches!(
            timed_plan,
            DispatchPlan::TimedForeground { timeout_ms: 30_000, ref request, .. }
                if request.wait.as_ref().is_some_and(|w| w.timed && w.call_id.as_str() == "ask-timed")
        ));

        // Timed path with timeout == -1 produces IndefiniteKeyed (wait.timed == false)
        let args_indef = parse_tool_args_json(
            r#"{"questions":[{"id":"pkg","question":"Continue?"}],"timeout":-1}"#,
        )
        .unwrap();
        let indef_plan = plan_execution(
            &AskUserToolConfig::timed(DEFAULT_TIMEOUT_SECS),
            &args_indef,
            &ExecutionContext::new(call_id("ask-indef"), None),
        )
        .unwrap();
        assert!(matches!(
            indef_plan,
            DispatchPlan::IndefiniteKeyed { ref request }
                if request.wait.as_ref().is_some_and(|w| !w.timed && w.call_id.as_str() == "ask-indef")
        ));

        // Subagent caller rejected with UserQuestionError::DelegatedCaller (spec.ts:654)
        let subagent_err = plan_execution(
            &AskUserToolConfig::timed(-1),
            &args_indef,
            &ExecutionContext::new(call_id("ask-sub"), Some(CallerAttestation::Subagent)),
        )
        .unwrap_err();
        assert_eq!(subagent_err.code, ToolAskUserErrorCode::UserQuestionError);
        assert_eq!(
            subagent_err.user_question_code,
            Some(UserQuestionErrorCode::DelegatedCaller)
        );

        // Empty questions rejected with UserQuestionError::EmptyQuestions (spec.ts:688)
        let empty_args = parse_tool_args_json(r#"{"questions":[]}"#).unwrap();
        let empty_err = plan_execution(
            &AskUserToolConfig::timed(-1),
            &empty_args,
            &ExecutionContext::new(call_id("ask-empty"), None),
        )
        .unwrap_err();
        assert_eq!(
            empty_err.user_question_code,
            Some(UserQuestionErrorCode::EmptyQuestions)
        );

        // Duplicate question ids rejected in timed mode (spec.ts:609)
        let dup_args = parse_tool_args_json(
            r#"{"questions":[{"id":"scope","question":"A?"},{"id":"scope","question":"B?"}],"timeout":-1}"#,
        )
        .unwrap();
        let dup_err = plan_execution(
            &AskUserToolConfig::timed(-1),
            &dup_args,
            &ExecutionContext::new(call_id("ask-dup"), None),
        )
        .unwrap_err();
        assert_eq!(dup_err.code, ToolAskUserErrorCode::InvalidArgs);
        assert!(dup_err.message.contains("\"scope\""));

        // Invalid timeouts rejected (spec.ts:593)
        for bad in [0.0, 1.5, -2.0, 2_147_484.0, f64::NAN, f64::INFINITY] {
            assert_eq!(
                validate_timeout_f64(bad).unwrap_err().code,
                ToolAskUserErrorCode::InvalidArgs
            );
        }
        for bad_json in [
            r#"{"questions":[{"id":"a","question":"q"}],"timeout":0}"#,
            r#"{"questions":[{"id":"a","question":"q"}],"timeout":1.5}"#,
            r#"{"questions":[{"id":"a","question":"q"}],"timeout":2147484}"#,
        ] {
            assert_eq!(
                parse_tool_args_json(bad_json).unwrap_err().code,
                ToolAskUserErrorCode::InvalidArgs
            );
        }
    }

    #[test]
    fn timed_session_rendering_and_cross_crate_projection_contract() {
        let cid = call_id("ask-timeout");
        let timed_schema = build_tool_schema(&AskUserToolConfig::timed(1)).unwrap();

        // Unclaimed timed session ticks to expiry and renders Pending JSON that folds into Continued
        let mut sess = TimedAskSession::new(cid.clone(), 1_000, 1_000, false).unwrap();
        assert_eq!(sess.next_timer_delay_ms(1_500), Some(500));
        assert_eq!(sess.tick(1_999).unwrap(), None);
        let pending_out = sess.tick(2_000).unwrap().expect("expired");
        assert!(sess.is_terminal());

        // Terminal state strictly rejects late answer, late timeout, late tick, late abort (A3)
        let sample_ans = AskUserQuestionAnswer {
            answers: vec![AskUserQuestionAnswerItem {
                id: "continue".to_owned(),
                selected: vec!["yes".to_owned()],
                custom: None,
            }],
        };
        assert_eq!(
            sess.resolve_answer(&sample_ans).unwrap_err().code,
            ToolAskUserErrorCode::AlreadySettled
        );
        assert_eq!(
            sess.on_client_timed_out().unwrap_err().code,
            ToolAskUserErrorCode::AlreadySettled
        );
        assert_eq!(
            sess.tick(3_000).unwrap_err().code,
            ToolAskUserErrorCode::AlreadySettled
        );
        assert_eq!(
            sess.on_parent_aborted().unwrap_err().code,
            ToolAskUserErrorCode::AlreadySettled
        );

        let rendered_blocks = render_content_blocks(&pending_out).unwrap();
        let RenderedTextBlock::Text(ref rendered_text) = rendered_blocks[0];
        let parsed = parse_json_with_limits(rendered_text, JsonLimits::default()).unwrap();
        let obj = parsed.as_object().unwrap();
        assert_eq!(obj["pending"].as_bool(), Some(true));
        assert_eq!(obj["callId"].as_str(), Some("ask-timeout"));
        assert_eq!(obj["message"].as_str(), Some(PENDING_NOTICE));

        // Cross-crate contract: harness-user-questions projection folds this exact rendered JSON
        let folded = fold_user_questions(&[
            UserQuestionProjectionEvent::RequestHeader {
                tools: Some(vec![ToolSchemaHeader {
                    name: timed_schema.name.to_owned(),
                    parameters: timed_schema.parameters,
                }]),
            },
            UserQuestionProjectionEvent::ToolCall {
                call_id: cid.clone(),
                name: TOOL_NAME.to_owned(),
                arguments: r#"{"questions":[{"id":"continue","question":"Continue?"}]}"#.to_owned(),
            },
            UserQuestionProjectionEvent::ToolResult {
                call_id: cid.clone(),
                content: vec![ContentTextBlock::Text(rendered_text.clone())],
                is_error: false,
                error_code: None,
            },
        ]);
        assert_eq!(folded.active.len(), 1);
        assert_eq!(folded.active[0].call_id, cid);
        assert_eq!(folded.active[0].state, UserQuestionState::Continued);

        // Multi-select + custom + skipped answer rendering matches DSH verbatim and round-trips
        let multi = AskUserQuestionAnswer {
            answers: vec![
                AskUserQuestionAnswerItem {
                    id: "targets".to_owned(),
                    selected: vec!["tests".to_owned(), "docs".to_owned()],
                    custom: Some("release notes".to_owned()),
                },
                AskUserQuestionAnswerItem {
                    id: "labels-only".to_owned(),
                    selected: vec!["tests".to_owned()],
                    custom: None,
                },
                AskUserQuestionAnswerItem {
                    id: "notes".to_owned(),
                    selected: vec![],
                    custom: Some("ship today".to_owned()),
                },
                AskUserQuestionAnswerItem {
                    id: "optional".to_owned(),
                    selected: vec![],
                    custom: None,
                },
            ],
        };
        let multi_out = output_from_timed_result(TimedUserQuestionResult::Answered(multi.clone()));
        let multi_json = render_output_json(&multi_out).unwrap();
        assert_eq!(
            multi_json,
            r#"{"answers":[{"id":"targets","selected":["tests","docs"],"custom":"release notes"},{"id":"labels-only","selected":["tests"]},{"id":"notes","selected":[],"custom":"ship today"},{"id":"optional","selected":[]}]}"#
        );
        assert_eq!(
            answer_batch_of(&[ContentTextBlock::Text(multi_json)]).unwrap(),
            multi.answers
        );

        // Client claim pauses expiry; releasing reschedules 0ms; parent abort fails closed
        let mut claimed = TimedAskSession::new(call_id("c-claim"), 100, 1_000, false).unwrap();
        let (claim, rem) = claimed.attach_claim(100, false).unwrap().unwrap();
        assert_eq!(rem, 1_000);
        assert_eq!(claimed.tick(5_000).unwrap(), None);
        assert_eq!(claimed.release_claim(claim, 5_000), Some(0));
        claimed.on_parent_aborted().unwrap();
        assert!(claimed.is_aborted());
        assert!(claimed.settled_output().is_none());
        assert_eq!(
            claimed.resolve_answer(&sample_ans).unwrap_err().code,
            ToolAskUserErrorCode::AlreadySettled
        );
    }

    #[test]
    fn boundaries_overflow_deep_json_non_ascii_and_debug_redaction() {
        // Overflow in TimedAskSession clock addition fails closed without panic
        assert_eq!(
            TimedAskSession::new(call_id("ovf"), u64::MAX, 1_000, false)
                .unwrap_err()
                .code,
            ToolAskUserErrorCode::LimitExceeded
        );

        // Deep JSON and malformed JSON fail closed without panic
        let deep = format!("{}{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1));
        assert_eq!(
            parse_tool_args_json(&deep).unwrap_err().code,
            ToolAskUserErrorCode::LimitExceeded
        );
        assert_eq!(
            parse_tool_args_json("").unwrap_err().code,
            ToolAskUserErrorCode::InvalidArgs
        );

        // Non-ASCII questions and answers round-trip through render_output_json
        let zh_args = parse_tool_args_json(
            r#"{"questions":[{"id":"范围","question":"请选择范围？😀","options":[{"label":"仅文档"}]}]}"#,
        )
        .unwrap();
        assert_eq!(zh_args.questions[0].id, "范围");
        let zh_out = output_from_answer(&AskUserQuestionAnswer {
            answers: vec![AskUserQuestionAnswerItem {
                id: "范围".to_owned(),
                selected: vec!["仅文档".to_owned()],
                custom: Some("附带测试🚀".to_owned()),
            }],
        });
        let zh_json = render_output_json(&zh_out).unwrap();
        assert_eq!(
            answer_batch_of(&[ContentTextBlock::Text(zh_json)]).unwrap()[0]
                .custom
                .as_deref(),
            Some("附带测试🚀")
        );

        // Full-field Debug redaction across all public types
        let opt = ToolQuestionOption::new("SECRET_OPT_01").with_description("SECRET_OPT_DESC_02");
        let q = ToolQuestionInput {
            id: "SECRET_QID_03".to_owned(),
            question: "SECRET_QUESTION_04".to_owned(),
            header: Some("SECRET_HEADER_05".to_owned()),
            options: Some(vec![opt]),
            multi_select: Some(true),
        };
        let args = ToolAskUserArgs {
            questions: vec![q.clone()],
            timeout_secs: Some(30),
        };
        let exec = ExecutionContext::new(
            call_id("SECRET_CALL_06"),
            Some(CallerAttestation::LiveRoot),
        );
        let plan = plan_execution(&AskUserToolConfig::timed(30), &args, &exec).unwrap();
        let ans_item = ToolAnswerItem {
            id: "SECRET_ANS_ID_07".to_owned(),
            selected: vec!["SECRET_SEL_08".to_owned()],
            custom: Some("SECRET_CUSTOM_09".to_owned()),
        };
        let ans_out = ToolAskUserOutput::Answers {
            answers: vec![ans_item.clone()],
        };
        let pend_out = ToolAskUserOutput::Pending {
            call_id: call_id("SECRET_PEND_CALL_10"),
            message: "SECRET_PEND_MSG_11".to_owned(),
        };
        let blk = RenderedTextBlock::Text("SECRET_RENDER_12".to_owned());
        let sess = TimedAskSession::new(call_id("SECRET_SESS_CALL_13"), 100, 1_000, false).unwrap();
        let err = ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "SECRET_ERR_14",
            "expected",
            "found",
            "test",
            "hint",
        );
        let dbg = format!(
            "{q:?} {args:?} {exec:?} {plan:?} {ans_item:?} {ans_out:?} {pend_out:?} {blk:?} {sess:?} {err:?}"
        );
        for secret in [
            "SECRET_OPT_01",
            "SECRET_OPT_DESC_02",
            "SECRET_QID_03",
            "SECRET_QUESTION_04",
            "SECRET_HEADER_05",
            "SECRET_CALL_06",
            "SECRET_ANS_ID_07",
            "SECRET_SEL_08",
            "SECRET_CUSTOM_09",
            "SECRET_PEND_CALL_10",
            "SECRET_PEND_MSG_11",
            "SECRET_RENDER_12",
            "SECRET_SESS_CALL_13",
            "SECRET_ERR_14",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }
}
