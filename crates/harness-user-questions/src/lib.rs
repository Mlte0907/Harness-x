//! `harness-user-questions` — Pure-`std` DeepSeek user-questions vocabulary, intent/answer
//! validation, session projection fold, blocking deadline state machine, foreground timed-wait
//! claims, and queued late-reply tracking.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-questions/src/types.ts:1-185`
//!     (`AskUserQuestionOption`, `AskUserQuestionIntent`, `AskUserQuestionItem`,
//!     `AskUserQuestionAnswerItem`, `AskUserQuestionAnswer`, `UserQuestionState`,
//!     `PendingUserQuestion`, `SettledUserQuestion`, `UserQuestionProjectionView`,
//!     `QuestionTimeoutId`, `QuestionTimeoutEvent`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/projection.ts:1-332`
//!     (`ASK_USER_QUESTION_TOOL`, `TIMED_WAIT_PARAMETER`, `isTimedAskUserQuestionSchema`,
//!     `questionsOf`, `isPendingResult`, `answerBatchOf`, `applyUserQuestionEvent`,
//!     `foldUserQuestions`, `userQuestionProjectionDefinition`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/question-deadline.ts:1-62`
//!     (`QuestionDeadline`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/timed-wait.ts:1-83`
//!     (`TimedQuestionWait`)
//!   - `upstream/dsh/packages/interaction/user-questions/src/index.ts:1-500`
//!     (`UserQuestionError`, `validateTimeout`, `assertLiveRoot`, `validateAsk`, `answer` batch
//!     validation & payload formatting, `queuedReplies` lifecycle tracking)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/user-questions/tests/projection.spec.ts:1-301`
//!     - `upstream/dsh/packages/interaction/user-questions/tests/question-deadline.spec.ts:1-51`
//!     - `upstream/dsh/packages/interaction/user-questions/tests/timed-wait.spec.ts:1-108`
//!     - `upstream/dsh/packages/interaction/user-questions/tests/user-questions.spec.ts:200-1216`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `UserQuestionErrorCode`,
//!     `AskUserQuestionIntent`, `UserQuestionState`, `QuestionTimeoutEvent`,
//!     `TimedUserQuestionResult`, `CallerAttestation`, `DeadlineState`, `DeadlineCloseReason`,
//!     `TimedWaitCloseReason`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     FS/Net/Process/Env/Clock/timer/Cordis I/O; timestamps `now_ms: u64` are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON recursion/node/byte caps, checked
//!     deadline addition, active/settled/claims DoS caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`UserQuestionError`]; questions, details, options,
//!     answers, custom text, and IDs are redacted from `Debug`)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch22.yaml`)**:
//!   - Cordis `TypertRemoteService` wiring, `user-questions/request` scoped waterfall dispatch,
//!     `setTimeout`/`AbortSignal`/`AsyncIterable` streaming (`attachWait`/`watchTimeout`),
//!     `agent/paused`/`agent/resumed` event emission, and `agent.steer` delivery are deferred to
//!     the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod deadline;
pub mod error;
pub mod json;
pub mod projection;
pub mod timed_wait;
pub mod types;
pub mod validation;

pub use deadline::{DeadlineCloseReason, DeadlineState, QuestionDeadline};
pub use error::{
    UserQuestionError, UserQuestionErrorCode, USER_QUESTION_ERROR_CODES, USER_QUESTION_ERROR_NAME,
};
pub use json::{parse_json, JsonValue, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES};
pub use projection::{
    answer_batch_of, apply_user_question_event, fold_user_questions, is_pending_result,
    is_timed_ask_user_question_schema, questions_of, validate_projection_view, ContentTextBlock,
    ToolSchemaHeader, UserQuestionFold, UserQuestionProjection, UserQuestionProjectionEvent,
    UserQuestionProjectionState,
};
pub use timed_wait::{ClaimId, TimedQuestionWait, TimedWaitCloseReason};
pub use types::{
    ApprovalDisplay, ApprovalRememberLabels, ApprovalSubject, AskRequestWait,
    AskUserQuestionAnswer, AskUserQuestionAnswerItem, AskUserQuestionIntent, AskUserQuestionItem,
    AskUserQuestionOption, AskUserQuestionRequest, CallerAttestation, LocalizedCopy,
    PendingUserQuestion, QuestionTimeoutEvent, QuestionTimeoutId, SettledUserQuestion,
    TimedUserQuestionResult, UserQuestionProjectionView, UserQuestionState, ASK_USER_QUESTION_TOOL,
    MAX_ACTIVE_QUESTIONS, MAX_CLAIMS_PER_WAIT, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH,
    MAX_SETTLED_QUESTIONS, MAX_TEXT_FIELD_BYTES, MAX_TIMEOUT_ID_BYTES, MAX_TIMEOUT_MS,
    PROJECTION_KEY, PROJECTION_STATE_VERSION, SERVICE_NAME, TIMED_WAIT_PARAMETER,
    TOOL_OUTCOME_UNKNOWN,
};
pub use validation::{
    format_late_reply_payload, validate_ask_request, validate_caller, validate_late_answer,
    validate_timeout_f64, validate_timeout_ms, QueuedReplyTracker,
};

/// `harness-user-questions` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use harness_types::{MessageId, ToolCallId};

    use super::*;

    fn call_id(s: &str) -> ToolCallId {
        ToolCallId::new(s).unwrap()
    }

    fn msg_id(s: &str) -> MessageId {
        MessageId::new(s).unwrap()
    }

    fn timed_schema() -> ToolSchemaHeader {
        ToolSchemaHeader {
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            parameters: parse_json(
                r#"{"type":"object","properties":{"questions":{"type":"array"},"timeout":{"type":"integer"}}}"#,
            )
            .unwrap(),
        }
    }

    fn legacy_schema() -> ToolSchemaHeader {
        ToolSchemaHeader {
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            parameters: parse_json(
                r#"{"type":"object","properties":{"questions":{"type":"array"}}}"#,
            )
            .unwrap(),
        }
    }

    const TOOL_ARGS: &str = r#"{"questions":[{"id":"scope","question":"Which scope?","header":"Scope","options":[{"label":"Tool only","description":"Only the tool package."},{"label":"Everything"}],"multi_select":true}]}"#;

    #[test]
    fn declared_caps_constants_and_error_codes_roundtrip() {
        assert!(declared_caps().is_empty());
        assert_eq!(SERVICE_NAME, "userQuestions");
        assert_eq!(ASK_USER_QUESTION_TOOL, "ask_user_question");
        assert_eq!(TIMED_WAIT_PARAMETER, "timeout");
        assert_eq!(PROJECTION_KEY, "userQuestions");
        assert_eq!(PROJECTION_STATE_VERSION, 2);
        assert_eq!(USER_QUESTION_ERROR_CODES.len(), 16);
        for wire in USER_QUESTION_ERROR_CODES {
            let parsed = UserQuestionErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(UserQuestionErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn projection_fold_matches_all_upstream_spec_cases() {
        let cid = call_id("call_ask_1");
        let cid2 = call_id("call_ask_2");
        let timed_hdr = UserQuestionProjectionEvent::RequestHeader {
            tools: Some(vec![timed_schema()]),
        };
        let legacy_hdr = UserQuestionProjectionEvent::RequestHeader {
            tools: Some(vec![legacy_schema()]),
        };
        let asked = UserQuestionProjectionEvent::ToolCall {
            call_id: cid.clone(),
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            arguments: TOOL_ARGS.to_owned(),
        };

        // Schema recognition (projection.spec.ts:76-81)
        assert!(is_timed_ask_user_question_schema(
            &timed_schema().name,
            &timed_schema().parameters
        ));
        assert!(!is_timed_ask_user_question_schema(
            &legacy_schema().name,
            &legacy_schema().parameters
        ));
        assert!(!is_timed_ask_user_question_schema(
            "bash",
            &timed_schema().parameters
        ));

        // Opens under timed schema and maps multi_select -> multi_select
        let opened = fold_user_questions(&[timed_hdr.clone(), asked.clone()]);
        assert_eq!(opened.active.len(), 1);
        assert_eq!(opened.active[0].state, UserQuestionState::Open);
        assert_eq!(opened.active[0].questions[0].multi_select, Some(true));
        assert_eq!(
            opened.active[0].questions[0].options.as_ref().unwrap().len(),
            2
        );

        // Legacy schema / missing header never tracked (projection.spec.ts:87-105)
        assert!(fold_user_questions(&[legacy_hdr.clone(), asked.clone()])
            .active
            .is_empty());
        assert!(fold_user_questions(&[asked.clone()]).active.is_empty());
        assert!(
            fold_user_questions(&[
                UserQuestionProjectionEvent::RequestHeader { tools: None },
                asked.clone()
            ])
            .active
            .is_empty()
        );

        // In-time answer settles; errors drop (projection.spec.ts:118-130)
        let settled = fold_user_questions(&[
            timed_hdr.clone(),
            asked.clone(),
            UserQuestionProjectionEvent::ToolResult {
                call_id: cid.clone(),
                content: vec![ContentTextBlock::Text(
                    r#"{"answers":[{"id":"scope","selected":["Tool only"]}]}"#.to_owned(),
                )],
                is_error: false,
                error_code: None,
            },
        ]);
        assert!(settled.active.is_empty());
        assert_eq!(settled.settled.len(), 1);
        assert_eq!(settled.settled[0].answers[0].selected, vec!["Tool only"]);

        let dropped_err = fold_user_questions(&[
            timed_hdr.clone(),
            asked.clone(),
            UserQuestionProjectionEvent::ToolResult {
                call_id: cid.clone(),
                content: vec![ContentTextBlock::Text(r#"{"answers":[]}"#.to_owned())],
                is_error: true,
                error_code: None,
            },
        ]);
        assert!(dropped_err.active.is_empty());
        assert!(dropped_err.settled.is_empty());

        // Pending result or TOOL_OUTCOME_UNKNOWN transitions to continued (projection.spec.ts:132-140)
        let pending_res = UserQuestionProjectionEvent::ToolResult {
            call_id: cid.clone(),
            content: vec![ContentTextBlock::Text(
                r#"{"pending":true,"callId":"call_ask_1"}"#.to_owned(),
            )],
            is_error: false,
            error_code: None,
        };
        let cont = fold_user_questions(&[timed_hdr.clone(), asked.clone(), pending_res.clone()]);
        assert_eq!(cont.active[0].state, UserQuestionState::Continued);

        let unknown_res = UserQuestionProjectionEvent::ToolResult {
            call_id: cid.clone(),
            content: vec![ContentTextBlock::Text("interrupted".to_owned())],
            is_error: true,
            error_code: Some(TOOL_OUTCOME_UNKNOWN.to_owned()),
        };
        let cont_unknown = fold_user_questions(&[timed_hdr.clone(), asked.clone(), unknown_res]);
        assert_eq!(cont_unknown.active[0].state, UserQuestionState::Continued);

        // Late reply admission settles continued question (projection.spec.ts:142-167)
        let late_settled = fold_user_questions(&[
            timed_hdr.clone(),
            asked.clone(),
            pending_res.clone(),
            UserQuestionProjectionEvent::UserMessage {
                reply_call_id: Some(cid.clone()),
                content: vec![ContentTextBlock::Text(
                    r#"{"answers":[{"id":"scope","selected":["Tool only"],"custom":"also docs"}]}"#
                        .to_owned(),
                )],
            },
        ]);
        assert!(late_settled.active.is_empty());
        assert_eq!(late_settled.settled.len(), 1);
        assert_eq!(
            late_settled.settled[0].answers[0].custom.as_deref(),
            Some("also docs")
        );

        // Unparseable late reply still settles with empty answers (projection.spec.ts:190-200)
        let late_empty = fold_user_questions(&[
            timed_hdr.clone(),
            asked.clone(),
            pending_res,
            UserQuestionProjectionEvent::UserMessage {
                reply_call_id: Some(cid.clone()),
                content: vec![ContentTextBlock::Text("not json".to_owned())],
            },
        ]);
        assert!(late_empty.active.is_empty());
        assert_eq!(late_empty.settled.len(), 1);
        assert!(late_empty.settled[0].answers.is_empty());

        // PTC pending sub-call enters fold even without timed header (projection.spec.ts:169-188)
        let sub_id = call_id("run_1:ptc:1");
        let ptc = fold_user_questions(&[UserQuestionProjectionEvent::ToolPtcDispatch {
            sub_call_id: sub_id.clone(),
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            arguments_json: TOOL_ARGS.to_owned(),
            is_error: false,
            content: vec![ContentTextBlock::Text(
                r#"{"pending":true,"callId":"run_1:ptc:1"}"#.to_owned(),
            )],
        }]);
        assert_eq!(ptc.active.len(), 1);
        assert_eq!(ptc.active[0].call_id, sub_id);
        assert_eq!(ptc.active[0].state, UserQuestionState::Continued);

        // Fork-inherited events ignored (projection.spec.ts:276-290)
        let inherited = UserQuestionProjection::init(2);
        let s1 = UserQuestionProjection::apply(&inherited, 0, &timed_hdr);
        let s2 = UserQuestionProjection::apply(&s1, 1, &asked);
        assert!(!s2.fold.timed);
        assert!(s2.fold.questions.active.is_empty());

        // validate_projection_view rejects duplicate active callIds
        let dup_view = UserQuestionProjectionView {
            active: vec![
                PendingUserQuestion {
                    call_id: cid2.clone(),
                    questions: vec![AskUserQuestionItem::new("q1", "Q?")],
                    state: UserQuestionState::Open,
                },
                PendingUserQuestion {
                    call_id: cid2,
                    questions: vec![AskUserQuestionItem::new("q1", "Q?")],
                    state: UserQuestionState::Continued,
                },
            ],
            settled: vec![],
        };
        assert_eq!(
            validate_projection_view(&dup_view).unwrap_err().code,
            UserQuestionErrorCode::InvalidProjectionState
        );
    }

    #[test]
    fn blocking_deadline_and_timed_wait_match_upstream_specs() {
        // QuestionDeadline (question-deadline.spec.ts:8-50)
        let mut dl = QuestionDeadline::new(10_000, 1_000).unwrap();
        assert_eq!(
            dl.watch_snapshot(10_000, false),
            Some(QuestionTimeoutEvent::RemainingMs(1_000))
        );
        assert_eq!(dl.watch_snapshot(10_000, true), None);
        assert_eq!(
            dl.watch_snapshot(10_250, false),
            Some(QuestionTimeoutEvent::RemainingMs(750))
        );
        assert!(dl.check_expiry(11_000));
        assert_eq!(dl.state(), DeadlineState::Closed(DeadlineCloseReason::Expired));
        assert!(!dl.hold(11_000));
        assert_eq!(dl.watch_snapshot(11_000, false), None);

        // Hold disables expiry permanently and stays idempotent
        let mut dl2 = QuestionDeadline::new(10_000, 1_000).unwrap();
        assert!(dl2.hold(10_500));
        assert!(!dl2.check_expiry(20_000));
        assert!(dl2.hold(20_000));
        assert_eq!(dl2.watch_snapshot(20_000, false), Some(QuestionTimeoutEvent::Held));
        assert_eq!(dl2.next_timer_delay_ms(20_000), None);
        dl2.close();
        assert_eq!(dl2.state(), DeadlineState::Closed(DeadlineCloseReason::ClosedByCaller));

        // Refuse hold right at deadline even before timer callback fires
        let mut dl3 = QuestionDeadline::new(10_000, 1_000).unwrap();
        assert!(!dl3.hold(11_000));
        assert_eq!(dl3.state(), DeadlineState::Closed(DeadlineCloseReason::Expired));

        // TimedQuestionWait (timed-wait.spec.ts:18-107)
        let mut w = TimedQuestionWait::new(1_000, 5_000, false).unwrap();
        assert_eq!(w.next_timer_delay_ms(5_999), Some(1));
        assert!(!w.tick(5_999));
        assert!(w.tick(6_000));
        assert_eq!(w.close_reason(), Some(TimedWaitCloseReason::TimedOut));

        // Multiple claims keep wait open past deadline; last release reschedules 0ms
        let mut w2 = TimedQuestionWait::new(1_000, 5_000, false).unwrap();
        let (c1, rem1) = w2.attach(1_000, false).unwrap().unwrap();
        assert_eq!(rem1, 5_000);
        let (c2, _) = w2.attach(2_000, false).unwrap().unwrap();
        assert_eq!(w2.next_timer_delay_ms(11_000), None);
        assert!(!w2.tick(11_000));
        assert_eq!(w2.release(c1, 11_000), None);
        assert_eq!(w2.release(c2, 11_000), Some(0));
        assert!(w2.tick(11_000));
        assert_eq!(w2.close_reason(), Some(TimedWaitCloseReason::TimedOut));

        // Pre-aborted parent starts closed and refuses claims
        let mut w_aborted = TimedQuestionWait::new(1_000, 5_000, true).unwrap();
        assert_eq!(w_aborted.close_reason(), Some(TimedWaitCloseReason::ParentAborted));
        assert_eq!(w_aborted.attach(1_000, false).unwrap(), None);

        // Expired unattended wait refuses late claim and closes as TimedOut
        let mut w_late = TimedQuestionWait::new(1_000, 5_000, false).unwrap();
        assert_eq!(w_late.attach(7_000, false).unwrap(), None);
        assert_eq!(w_late.close_reason(), Some(TimedWaitCloseReason::TimedOut));
    }

    #[test]
    fn validation_intents_late_answers_and_queued_reply_tracker_match_upstream_spec() {
        // Timeout validation (user-questions.spec.ts:1049)
        assert!(validate_timeout_ms(1).is_ok());
        assert!(validate_timeout_ms(MAX_TIMEOUT_MS).is_ok());
        assert_eq!(validate_timeout_ms(0).unwrap_err().code, UserQuestionErrorCode::BadTimeout);
        assert_eq!(
            validate_timeout_ms(MAX_TIMEOUT_MS + 1).unwrap_err().code,
            UserQuestionErrorCode::BadTimeout
        );
        for bad in [0.0, -1.0, 1.5, f64::NAN, f64::INFINITY, 2_147_483_648.0] {
            assert_eq!(
                validate_timeout_f64(bad).unwrap_err().code,
                UserQuestionErrorCode::BadTimeout
            );
        }

        // Caller attestation
        assert!(validate_caller(CallerAttestation::LiveRoot).is_ok());
        assert_eq!(
            validate_caller(CallerAttestation::NotLive).unwrap_err().code,
            UserQuestionErrorCode::CallerNotLive
        );
        assert_eq!(
            validate_caller(CallerAttestation::Subagent).unwrap_err().code,
            UserQuestionErrorCode::DelegatedCaller
        );

        // Plan-review intent validation (user-questions.spec.ts:300-355)
        let mut plan_q = AskUserQuestionItem::new("plan-review", "Approve?");
        plan_q.options = Some(vec![
            AskUserQuestionOption::new("Approve"),
            AskUserQuestionOption::new("Keep planning"),
        ]);
        plan_q.intent = Some(AskUserQuestionIntent::PlanReview {
            approve: "Approve".to_owned(),
            call_id: None,
        });
        // Missing detail rejected
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![plan_q.clone()],
                caller: None,
                aborted: false,
                wait: None,
                timeout_ms: None,
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::BadIntent
        );
        plan_q.detail = Some("# Plan".to_owned());
        assert!(validate_ask_request(&AskUserQuestionRequest {
            questions: vec![plan_q],
            caller: None,
            aborted: false,
            wait: None,
            timeout_ms: None,
        })
        .is_ok());

        // Approval intent rules (user-questions.spec.ts:980-1035)
        let approval_q = AskUserQuestionItem {
            id: "access".to_owned(),
            question: "Allow access?".to_owned(),
            detail: Some("Scope".to_owned()),
            header: None,
            options: Some(vec![
                AskUserQuestionOption::new("Task"),
                AskUserQuestionOption::new("Deny"),
                AskUserQuestionOption::new("Always allow"),
                AskUserQuestionOption::new("Always deny"),
            ]),
            multi_select: None,
            intent: Some(AskUserQuestionIntent::Approval {
                approve: "Task".to_owned(),
                reject: "Deny".to_owned(),
                remember: Some(ApprovalRememberLabels {
                    approve: "Always allow".to_owned(),
                    reject: "Always deny".to_owned(),
                }),
                subject: None,
                display: None,
            }),
        };
        assert!(validate_ask_request(&AskUserQuestionRequest {
            questions: vec![approval_q.clone()],
            caller: Some(CallerAttestation::LiveRoot),
            aborted: false,
            wait: None,
            timeout_ms: Some(30_000),
        })
        .is_ok());
        // Approval with wait rejected
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![approval_q.clone()],
                caller: None,
                aborted: false,
                wait: Some(AskRequestWait {
                    call_id: call_id("c1"),
                    timed: true
                }),
                timeout_ms: None,
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::BadIntent
        );
        // Approval with extra option rejected
        let mut extra_opt = approval_q.clone();
        extra_opt
            .options
            .as_mut()
            .unwrap()
            .push(AskUserQuestionOption::new("Extra"));
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![extra_opt],
                caller: None,
                aborted: false,
                wait: None,
                timeout_ms: None,
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::BadIntent
        );

        // Late answer validation & payload serialization
        let pending = PendingUserQuestion {
            call_id: call_id("ask-timed"),
            questions: vec![AskUserQuestionItem::new("scope", "Which scope?")],
            state: UserQuestionState::Continued,
        };
        assert_eq!(
            validate_late_answer(&pending, &AskUserQuestionAnswer { answers: vec![] })
                .unwrap_err()
                .code,
            UserQuestionErrorCode::BadAnswer
        );
        let valid_ans = AskUserQuestionAnswer {
            answers: vec![AskUserQuestionAnswerItem {
                id: "scope".to_owned(),
                selected: vec!["Tool only".to_owned()],
                custom: None,
            }],
        };
        assert!(validate_late_answer(&pending, &valid_ans).is_ok());
        let payload =
            format_late_reply_payload(&pending.call_id, &pending.questions, &valid_ans).unwrap();
        let reparsed = parse_json(&payload).unwrap();
        assert_eq!(
            reparsed.as_object().unwrap()["kind"].as_str(),
            Some("answer_to_pending_question")
        );

        // QueuedReplyTracker lifecycle (user-questions.spec.ts:760-890)
        let mut tracker = QueuedReplyTracker::new();
        let cid = call_id("c-late");
        let m1 = msg_id("m1");
        let m2 = msg_id("m2");
        tracker.reserve(cid.clone(), m1.clone(), false).unwrap();
        assert_eq!(
            tracker.reserve(cid.clone(), m2.clone(), false).unwrap_err().code,
            UserQuestionErrorCode::ReplyQueued
        );
        tracker.on_inbox_claimed(cid.clone(), m1.clone(), 1);
        // Second unrelated claim does not overwrite m1's turn
        tracker.on_inbox_claimed(cid.clone(), m2.clone(), 2);
        tracker.on_turn_end(1);
        assert!(!tracker.is_queued(&cid));
        // Retry succeeds after aborted turn released reservation
        tracker.reserve(cid.clone(), m2.clone(), false).unwrap();
        tracker.on_inbox_discarded(&cid, &m2);
        assert!(!tracker.is_queued(&cid));
    }

    #[test]
    fn boundaries_overflow_json_depth_and_debug_redaction() {
        // Checked arithmetic overflow in deadline and timed-wait
        assert_eq!(
            QuestionDeadline::new(u64::MAX, 1).unwrap_err().code,
            UserQuestionErrorCode::LimitExceeded
        );
        assert_eq!(
            TimedQuestionWait::new(u64::MAX, 1, false).unwrap_err().code,
            UserQuestionErrorCode::LimitExceeded
        );

        // JSON depth cap enforced fail-closed
        let deep = format!("{}{}", "[".repeat(MAX_JSON_DEPTH + 1), "]".repeat(MAX_JSON_DEPTH + 1));
        assert_eq!(
            parse_json(&deep).unwrap_err().code,
            UserQuestionErrorCode::LimitExceeded
        );
        assert_eq!(questions_of(&deep), None);

        // Debug redacts question text, options, detail, header, intent labels, answers, custom text, and IDs
        let tid = QuestionTimeoutId::new("SECRET_TIMEOUT_ID_01").unwrap();
        let cid = call_id("SECRET_CALL_ID_02");
        let item = AskUserQuestionItem {
            id: "SECRET_QID_03".to_owned(),
            question: "SECRET_QUESTION_04".to_owned(),
            detail: Some("SECRET_DETAIL_05".to_owned()),
            header: Some("SECRET_HEADER_06".to_owned()),
            options: Some(vec![AskUserQuestionOption {
                label: "SECRET_OPT_LABEL_07".to_owned(),
                description: Some("SECRET_OPT_DESC_08".to_owned()),
            }]),
            multi_select: Some(false),
            intent: Some(AskUserQuestionIntent::Approval {
                approve: "SECRET_APPROVE_09".to_owned(),
                reject: "SECRET_REJECT_10".to_owned(),
                remember: Some(ApprovalRememberLabels {
                    approve: "SECRET_REM_APP_11".to_owned(),
                    reject: "SECRET_REM_REJ_12".to_owned(),
                }),
                subject: Some(ApprovalSubject {
                    name: "SECRET_SUBJ_13".to_owned(),
                    icon: Some("SECRET_ICON_14".to_owned()),
                }),
                display: Some(ApprovalDisplay {
                    question: LocalizedCopy {
                        en: "SECRET_LOC_15".to_owned(),
                        locales: BTreeMap::new(),
                    },
                    detail: None,
                    approve: None,
                }),
            }),
        };
        let ans = AskUserQuestionAnswer {
            answers: vec![AskUserQuestionAnswerItem {
                id: "SECRET_ANS_ID_16".to_owned(),
                selected: vec!["SECRET_SELECTED_17".to_owned()],
                custom: Some("SECRET_CUSTOM_18".to_owned()),
            }],
        };
        let pending = PendingUserQuestion {
            call_id: cid.clone(),
            questions: vec![item.clone()],
            state: UserQuestionState::Open,
        };
        let settled = SettledUserQuestion {
            call_id: cid.clone(),
            answers: ans.answers.clone(),
        };
        let res = TimedUserQuestionResult::Pending { call_id: cid };
        let dbg = format!("{tid:?} {item:?} {ans:?} {pending:?} {settled:?} {res:?}");
        for secret in [
            "SECRET_TIMEOUT_ID_01",
            "SECRET_CALL_ID_02",
            "SECRET_QID_03",
            "SECRET_QUESTION_04",
            "SECRET_DETAIL_05",
            "SECRET_HEADER_06",
            "SECRET_OPT_LABEL_07",
            "SECRET_OPT_DESC_08",
            "SECRET_APPROVE_09",
            "SECRET_REJECT_10",
            "SECRET_REM_APP_11",
            "SECRET_REM_REJ_12",
            "SECRET_SUBJ_13",
            "SECRET_ICON_14",
            "SECRET_LOC_15",
            "SECRET_ANS_ID_16",
            "SECRET_SELECTED_17",
            "SECRET_CUSTOM_18",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }

    #[test]
    fn extra_boundaries_reask_mid_session_switch_claims_cap_and_non_ascii() {
        // Re-asking under reused callId moves it to the end in Open state (projection.spec.ts:227-240)
        let c1 = call_id("call_1");
        let c2 = call_id("call_2");
        let timed_hdr = UserQuestionProjectionEvent::RequestHeader {
            tools: Some(vec![timed_schema()]),
        };
        let legacy_hdr = UserQuestionProjectionEvent::RequestHeader {
            tools: Some(vec![legacy_schema()]),
        };
        let ask1 = UserQuestionProjectionEvent::ToolCall {
            call_id: c1.clone(),
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            arguments: TOOL_ARGS.to_owned(),
        };
        let ask2 = UserQuestionProjectionEvent::ToolCall {
            call_id: c2.clone(),
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            arguments: r#"{"questions":[{"id":"name","question":"名字？"}]}"#.to_owned(),
        };
        let pending1 = UserQuestionProjectionEvent::ToolResult {
            call_id: c1.clone(),
            content: vec![ContentTextBlock::Text(r#"{"pending":true}"#.to_owned())],
            is_error: false,
            error_code: None,
        };
        let view = fold_user_questions(&[timed_hdr.clone(), ask1.clone(), ask2.clone(), pending1, ask1.clone()]);
        assert_eq!(view.active.len(), 2);
        assert_eq!(view.active[0].call_id, c2);
        assert_eq!(view.active[1].call_id, c1);
        assert_eq!(view.active[1].state, UserQuestionState::Open);

        // Mid-session switch from timed -> legacy stops tracking later calls while keeping earlier ones
        let c3 = call_id("call_3");
        let ask3 = UserQuestionProjectionEvent::ToolCall {
            call_id: c3,
            name: ASK_USER_QUESTION_TOOL.to_owned(),
            arguments: TOOL_ARGS.to_owned(),
        };
        let switched = fold_user_questions(&[timed_hdr, ask1, legacy_hdr, ask3]);
        assert_eq!(switched.active.len(), 1);
        assert_eq!(switched.active[0].call_id, c1);

        // Strict answer_batch_of rejects extra key on answer item
        assert_eq!(
            answer_batch_of(&[ContentTextBlock::Text(
                r#"{"answers":[{"id":"q","selected":[],"extra":true}]}"#.to_owned()
            )]),
            None
        );

        // Non-ASCII late reply payload round-trips through answer_batch_of
        let q_zh = AskUserQuestionItem::new("q-zh", "请选择范围？😀");
        let a_zh = AskUserQuestionAnswer {
            answers: vec![AskUserQuestionAnswerItem {
                id: "q-zh".to_owned(),
                selected: vec!["仅工具".to_owned()],
                custom: Some("附带文档🚀".to_owned()),
            }],
        };
        let encoded = format_late_reply_payload(&c1, &[q_zh], &a_zh).unwrap();
        let decoded = answer_batch_of(&[ContentTextBlock::Text(encoded)]).unwrap();
        assert_eq!(decoded, a_zh.answers);

        // TimedQuestionWait: MAX_CLAIMS_PER_WAIT cap & parent abort clears claims
        let mut wait = TimedQuestionWait::new(100, 5_000, false).unwrap();
        assert_eq!(wait.attach(100, true).unwrap(), None);
        for _ in 0..MAX_CLAIMS_PER_WAIT {
            assert!(wait.attach(100, false).unwrap().is_some());
        }
        assert_eq!(
            wait.attach(100, false).unwrap_err().code,
            UserQuestionErrorCode::LimitExceeded
        );
        wait.on_parent_aborted();
        assert_eq!(wait.claim_count(), 0);
        assert_eq!(wait.close_reason(), Some(TimedWaitCloseReason::ParentAborted));

        // Validation: empty questions, aborted, mutually exclusive wait + timeout_ms, open late answer
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![],
                caller: None,
                aborted: false,
                wait: None,
                timeout_ms: None,
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::EmptyQuestions
        );
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![AskUserQuestionItem::new("q", "Q?")],
                caller: None,
                aborted: true,
                wait: None,
                timeout_ms: None,
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::AskAborted
        );
        assert_eq!(
            validate_ask_request(&AskUserQuestionRequest {
                questions: vec![AskUserQuestionItem::new("q", "Q?")],
                caller: None,
                aborted: false,
                wait: Some(AskRequestWait {
                    call_id: c1.clone(),
                    timed: true,
                }),
                timeout_ms: Some(1_000),
            })
            .unwrap_err()
            .code,
            UserQuestionErrorCode::BadTimeout
        );
        assert_eq!(
            validate_late_answer(
                &PendingUserQuestion {
                    call_id: c1.clone(),
                    questions: vec![AskUserQuestionItem::new("q", "Q?")],
                    state: UserQuestionState::Open,
                },
                &AskUserQuestionAnswer {
                    answers: vec![AskUserQuestionAnswerItem {
                        id: "q".to_owned(),
                        selected: vec![],
                        custom: None,
                    }],
                },
            )
            .unwrap_err()
            .code,
            UserQuestionErrorCode::BadAnswer
        );

        // QueuedReplyTracker durable inbox check & steer rollback
        let mut tracker = QueuedReplyTracker::new();
        assert_eq!(
            tracker.reserve(c1.clone(), msg_id("m1"), true).unwrap_err().code,
            UserQuestionErrorCode::ReplyQueued
        );
        tracker.reserve(c1.clone(), msg_id("m1"), false).unwrap();
        tracker.release_on_steer_error(&c1, &msg_id("m1"));
        assert!(!tracker.is_queued(&c1));
        assert_eq!(
            QuestionTimeoutId::new("").unwrap_err().code,
            UserQuestionErrorCode::InvalidTimeoutId
        );
        assert_eq!(
            QuestionTimeoutId::new("t".repeat(MAX_TIMEOUT_ID_BYTES + 1))
                .unwrap_err()
                .code,
            UserQuestionErrorCode::InvalidTimeoutId
        );
    }
}
