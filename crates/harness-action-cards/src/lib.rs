//! `harness-action-cards` — Pure-`std` DeepSeek action-card vocabulary, fenced block extractor,
//! bounded JSON parser, session projection fold, status notice formatter, and user-action
//! decision logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/types.ts:1-80`
//!     (`ActionCardFields`, `ActionCardId`, `ActionCardFence`, `ActionCardProposal`,
//!     `ActionCardDecision`, `ActionCardView`, `ActionCardResult`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/fence.ts:1-66`
//!     (`ACTION_CARD_FENCE`, `actionCardFences`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/projection.ts:1-131`
//!     (`cardFieldsSchema`, `decisionSchema`, `ActionCardState`, `actionCardProjection`)
//!   - `upstream/dsh/packages/interaction/action-cards/src/index.ts:1-362`
//!     (`isPluginStopping`, `ActionCardVerb`, `ActionCardKind`, `skillProvider`, `register`,
//!     `record`, `act`, `dismiss`, `perform`, `agent/pre-step` status notice builder)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/action-cards/tests/fence.spec.ts:1-35`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/projection.spec.ts:70-182`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/act.spec.ts:1-168`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/status.spec.ts:18-40`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/__snapshots__/status.spec.ts.snap`
//!     - `upstream/dsh/packages/interaction/action-cards/tests/skills.spec.ts:1-41`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ActionCardErrorCode`,
//!     `ActionCardResult`, `SessionOrigin`, `AssistantContentBlock`, `ActionCardProjectionEvent`,
//!     `FiberState`, `PreActDecision`, `DismissOutcome`, `PerformGate`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     FS/Net/Process/Env/Clock/Cordis I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (linear O(N) regex-free fence parser, bounded
//!     RFC-8259 JSON nesting/node/byte caps, bounded fiber chain depth cap, checked arithmetic,
//!     zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`ActionCardError`]; card IDs, titles, briefs,
//!     details, decision fields, refusal reasons, and status notices are redacted from `Debug`)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch22.yaml`)**:
//!   - Cordis `TypertRemoteService` registration, `sessionProjections`/`agents`/`remoteAccess`/
//!     `sandboxPolicy` live service hooks, concurrent per-card Promise coalescing (`coalesce`),
//!     volatile config updates, and `agent/pre-step` waterfall wiring are deferred to the
//!     host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod decision;
pub mod error;
pub mod fence;
pub mod json;
pub mod projection;
pub mod types;

pub use decision::{
    check_pre_act, decide_dismiss, decide_perform, is_plugin_stopping, should_list_card_skill,
    ActionCardKindRegistry, ActionCardKindSpec, DismissOutcome, FiberNode, FiberState,
    PerformGate, PreActDecision,
};
pub use error::{ActionCardError, ActionCardErrorCode, ACTION_CARD_ERROR_CODES};
pub use fence::action_card_fences;
pub use json::{encode_json, parse_json, JsonValue, MAX_JSON_BYTES, MAX_JSON_DEPTH, MAX_JSON_NODES};
pub use projection::{
    build_status_notice, card_fields_of, parse_card_fields, parse_decision, ActionCardProjection,
    ActionCardProjectionEvent, ActionCardState, ActionCardStatusMeta, ActionCardStatusNotice,
    AssistantContentBlock, ParsedCardFields, SessionOrigin,
};
pub use types::{
    ActionCardDecision, ActionCardFields, ActionCardId, ActionCardProposal, ActionCardResult,
    ActionCardVerb, ActionCardView, ACTION_CARD_FENCE, DISMISSED_PHASE, DISMISS_VERB,
    LEGACY_PLUGIN_RECORD_TYPE, MAX_ACTION_NAME_BYTES, MAX_BRIEF_BYTES, MAX_CARDS_PER_SESSION,
    MAX_CARD_ID_BYTES, MAX_FENCES_PER_TEXT, MAX_FENCE_TEXT_BYTES, MAX_FIBER_CHAIN_DEPTH,
    MAX_KINDS, MAX_PHASE_BYTES, MAX_TITLE_BYTES, PROJECTION_KEY, PROJECTION_STATE_VERSION,
    REFUSAL_ACCESS_DENIED, REFUSAL_CLOSING, REFUSAL_NOT_LIVE_ROOT, REFUSAL_READ_ONLY,
    REFUSAL_UNAVAILABLE, REFUSAL_UNKNOWN, SERVICE_NAME, STATUS_CLOSING, STATUS_PREAMBLE,
};

/// `harness-action-cards` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn card_block(json: &str) -> String {
        format!("```action-card\n{json}\n```")
    }

    fn answer_event(seq: u64, turn: u64, id: &str, text: &str, interrupted: bool) -> ActionCardProjectionEvent {
        ActionCardProjectionEvent::AssistantMessage {
            seq,
            turn,
            message_id: id.to_owned(),
            interrupted,
            content: vec![AssistantContentBlock::Text(text.to_owned())],
        }
    }

    #[test]
    fn declared_caps_constants_and_error_codes_roundtrip() {
        assert!(declared_caps().is_empty());
        assert_eq!(SERVICE_NAME, "actionCards");
        assert_eq!(ACTION_CARD_FENCE, "action-card");
        assert_eq!(PROJECTION_KEY, "actionCards");
        assert_eq!(PROJECTION_STATE_VERSION, 4);
        assert_eq!(ACTION_CARD_ERROR_CODES.len(), 9);
        for wire in ACTION_CARD_ERROR_CODES {
            let parsed = ActionCardErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(ActionCardErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn fence_extraction_matches_all_upstream_spec_cases() {
        // fence.spec.ts:4-10
        assert_eq!(
            action_card_fences("Answer.\n\n```action-card\n{\"a\":1}\n```\n").unwrap(),
            vec!["{\"a\":1}"]
        );
        assert_eq!(
            action_card_fences("x\n~~~~ Action-Card extra words\n{\"b\":2}\n~~~~\nafter").unwrap(),
            vec!["{\"b\":2}"]
        );
        assert_eq!(
            action_card_fences("```action-card{\"c\":3}\n{\"c\":3}\n```").unwrap(),
            vec!["{\"c\":3}"]
        );
        assert_eq!(
            action_card_fences("```action-card\r\n{\"d\":4}\r\n```").unwrap(),
            vec!["{\"d\":4}"]
        );
        assert_eq!(
            action_card_fences("```action-card\n1\n```\ntext\n```action-card\n2\n```").unwrap(),
            vec!["1", "2"]
        );

        // fence.spec.ts:12-16
        assert_eq!(
            action_card_fences("  ```action-card\n  {\"a\":1}\n    {\"b\":2}\n   ```").unwrap(),
            vec!["{\"a\":1}\n  {\"b\":2}"]
        );
        assert_eq!(
            action_card_fences("text\n```action-card\n{\"open\":true}").unwrap(),
            vec!["{\"open\":true}"]
        );
        assert_eq!(
            action_card_fences("````action-card\n{\"a\":1}\n```\n````").unwrap(),
            vec!["{\"a\":1}\n```"]
        );

        // fence.spec.ts:18-23
        assert_eq!(
            action_card_fences("- ```json\n  {\"a\":1}\n  ```\n\nText.\n\n```action-card\n{\"b\":2}\n```").unwrap(),
            vec!["{\"b\":2}"]
        );
        assert_eq!(
            action_card_fences("10. ```action-card\n    {\"c\":3}\n       ```\nafter").unwrap(),
            vec!["{\"c\":3}"]
        );
        assert_eq!(
            action_card_fences("- ```action-card\n  {\"d\":4}\n      ```\n  ```").unwrap(),
            vec!["{\"d\":4}\n    ```"]
        );
        assert_eq!(
            action_card_fences("1. Step\n   ```action-card\n   {\"e\":5}\n   ```").unwrap(),
            vec!["{\"e\":5}"]
        );

        // fence.spec.ts:25-34
        for skipped in [
            "No card here.",
            "action-card mentioned in prose only",
            "```json\n{\"action-card\":true}\n```",
            "```action-cards\n{}\n```",
            "````md\n```action-card\n{\"e\":5}\n```\n````",
            "    ```action-card\n    {\"f\":6}\n    ```",
            "- Item\n  - Nested\n    ```action-card\n    {\"f\":6}\n    ```",
            "> ```action-card\n> {\"h\":8}\n> ```",
            "```action-card `x`\n{\"g\":7}\n```",
        ] {
            assert_eq!(
                action_card_fences(skipped).unwrap(),
                Vec::<String>::new(),
                "expected empty for {skipped:?}"
            );
        }
    }

    #[test]
    fn projection_fold_matches_upstream_spec() {
        let valid_json = r#"{"action":"test_action","title":"Counter","brief":"Keep count visible","details":{"value":"a"}}"#;

        // First valid block in a turn wins; later answers of same turn ignored (projection.spec.ts:70-89)
        let state = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[
                answer_event(1, 1, "msg-1", &format!("Intro\n\n{}", card_block(valid_json)), false),
                answer_event(2, 1, "msg-2", &card_block(valid_json), false),
            ],
        )
        .unwrap();
        assert_eq!(state.view.proposals.len(), 1);
        assert_eq!(state.view.proposals["msg-1"].title, "Counter");
        assert_eq!(state.view.proposals["msg-1"].turn, 1);

        // Skips broken JSON and blank title, trims valid title
        let mixed = format!(
            "{}\n{}\n{}\n{}",
            card_block("{broken"),
            card_block(r#"{"action":"a","title":" ","brief":"b","details":{}}"#),
            card_block(r#"{"action":"a","title":"  Second  ","brief":"  Brief  ","details":{}}"#),
            card_block(valid_json)
        );
        let state = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[answer_event(1, 1, "msg-trim", &mixed, false)],
        )
        .unwrap();
        assert_eq!(state.view.proposals["msg-trim"].title, "Second");
        assert_eq!(state.view.proposals["msg-trim"].brief, "Brief");

        // Reasoning blocks are never read; interrupted answers and subagent Sessions offer no cards
        let reasoning_only = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[ActionCardProjectionEvent::AssistantMessage {
                seq: 1,
                turn: 1,
                message_id: "msg-r".to_owned(),
                interrupted: false,
                content: vec![
                    AssistantContentBlock::Reasoning(card_block(valid_json)),
                    AssistantContentBlock::Text("No card.".to_owned()),
                ],
            }],
        )
        .unwrap();
        assert!(reasoning_only.view.proposals.is_empty());

        let interrupted = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[
                answer_event(1, 1, "msg-int", &card_block(valid_json), true),
                answer_event(2, 2, "msg-ok", &card_block(valid_json), false),
            ],
        )
        .unwrap();
        assert_eq!(interrupted.view.proposals.len(), 1);
        assert!(interrupted.view.proposals.contains_key("msg-ok"));

        let subagent = ActionCardProjection::fold(
            SessionOrigin::Subagent,
            0,
            &[answer_event(1, 1, "msg-sub", &card_block(valid_json), false)],
        )
        .unwrap();
        assert!(subagent.view.proposals.is_empty());

        // Fork-inherited events ignored (projection.spec.ts:137-146)
        let forked = ActionCardProjection::fold(
            SessionOrigin::Root,
            5,
            &[
                answer_event(4, 1, "msg-parent", &card_block(valid_json), false),
                answer_event(5, 2, "msg-own", &card_block(valid_json), false),
            ],
        )
        .unwrap();
        assert_eq!(forked.view.proposals.len(), 1);
        assert!(forked.view.proposals.contains_key("msg-own"));

        // Decisions, malformed skipping, legacy plugin record, and status notice acknowledgement
        let d_a = parse_json(r#"{"cardId":"a","action":"test_action","phase":"creating","data":{"value":1}}"#).unwrap();
        let d_bad = parse_json(r#"{"cardId":"a","action":"test_action","phase":""}"#).unwrap();
        let d_b = parse_json(r#"{"cardId":"b","action":"test_action","phase":"dismissed"}"#).unwrap();
        let d_legacy = parse_json(r#"{"cardId":"c","action":"test_action","phase":"dismissed"}"#).unwrap();
        let state = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[
                ActionCardProjectionEvent::Decision { seq: 10, raw: d_a },
                ActionCardProjectionEvent::Decision { seq: 11, raw: d_bad },
                ActionCardProjectionEvent::Decision { seq: 12, raw: d_b },
                ActionCardProjectionEvent::LegacyPluginRecord {
                    seq: 13,
                    record_type: LEGACY_PLUGIN_RECORD_TYPE.to_owned(),
                    raw: d_legacy,
                },
                ActionCardProjectionEvent::UserMessage {
                    seq: 14,
                    action_cards_through: Some(10),
                },
                ActionCardProjectionEvent::UserMessage {
                    seq: 15,
                    action_cards_through: None,
                },
            ],
        )
        .unwrap();
        assert_eq!(state.view.decisions.len(), 3);
        assert_eq!(state.pending_status.len(), 2);
        assert!(!state.pending_status.contains_key("a"));
        assert_eq!(state.pending_status.get("b"), Some(&12));
        assert_eq!(state.pending_status.get("c"), Some(&13));
    }

    #[test]
    fn status_notice_matches_upstream_snapshot_verbatim() {
        // status.spec.ts:18-40 & status.spec.ts.snap
        let mut reg = ActionCardKindRegistry::new();
        reg.register(ActionCardKindSpec {
            action: "test_action".to_owned(),
            verbs: BTreeMap::new(),
            open_phases: vec![],
            status_guidance: Some("Failed runs can be retried from their card.".to_owned()),
            status_fields: Some(vec!["reason".to_owned()]),
        })
        .unwrap();

        let p1 = card_block(r#"{"action":"test_action","title":"Counter","brief":"b","details":{"value":"a"}}"#);
        let p2 = card_block(r#"{"action":"test_action","title":"Second","brief":"b","details":{"value":"b"}}"#);
        let d1 = parse_json(r#"{"cardId":"c1","action":"test_action","phase":"failed","data":{"reason":"timeout","internal":"x"}}"#).unwrap();
        let d2 = parse_json(r#"{"cardId":"c2","action":"test_action","phase":"dismissed"}"#).unwrap();
        let d3 = parse_json(r#"{"cardId":"orphan","action":"retired_action","phase":"done"}"#).unwrap();

        let state = ActionCardProjection::fold(
            SessionOrigin::Root,
            0,
            &[
                answer_event(1, 1, "c1", &p1, false),
                answer_event(2, 2, "c2", &p2, false),
                ActionCardProjectionEvent::Decision { seq: 3, raw: d1 },
                ActionCardProjectionEvent::Decision { seq: 4, raw: d2 },
                ActionCardProjectionEvent::Decision { seq: 5, raw: d3 },
            ],
        )
        .unwrap();

        let notice = build_status_notice(&state, &reg.status_meta_map())
            .unwrap()
            .expect("pending notice");
        assert_eq!(notice.through, 5);
        let expected = "Latest status of action cards from user actions and background work. These are status facts, not a request to start or retry work. Use these receipts instead of the earlier proposal when describing progress. Failed runs can be retried from their card. Continue with the user\u{2019}s current request.\n[{\"action\":\"test_action\",\"title\":\"Counter\",\"phase\":\"failed\",\"data\":{\"reason\":\"timeout\"}},{\"action\":\"test_action\",\"title\":\"Second\",\"phase\":\"dismissed\"},{\"action\":\"retired_action\",\"phase\":\"done\"}]";
        assert_eq!(notice.text, expected);

        // Once acknowledged, notice returns None
        let acked = ActionCardProjection::apply(
            state,
            &ActionCardProjectionEvent::UserMessage {
                seq: 6,
                action_cards_through: Some(notice.through),
            },
        )
        .unwrap();
        assert!(build_status_notice(&acked, &reg.status_meta_map())
            .unwrap()
            .is_none());
    }

    #[test]
    fn act_dismiss_perform_retired_and_stopping_decisions_match_upstream_spec() {
        let mut reg = ActionCardKindRegistry::new();
        let mut verbs = BTreeMap::new();
        verbs.insert("start".to_owned(), ActionCardVerb::default());
        verbs.insert("publish".to_owned(), ActionCardVerb { global: true, writes: false });
        verbs.insert("write".to_owned(), ActionCardVerb { global: false, writes: true });
        reg.register(ActionCardKindSpec {
            action: "test_action".to_owned(),
            verbs,
            open_phases: vec!["failed".to_owned()],
            status_guidance: None,
            status_fields: None,
        })
        .unwrap();

        // Duplicate registration rejected
        assert_eq!(
            reg.register(ActionCardKindSpec {
                action: "test_action".to_owned(),
                verbs: BTreeMap::new(),
                open_phases: vec![],
                status_guidance: None,
                status_fields: None,
            })
            .unwrap_err()
            .code,
            ActionCardErrorCode::DuplicateKind
        );

        let card_id = ActionCardId::new("card-1").unwrap();
        let proposal = ActionCardProposal {
            card_id: card_id.clone(),
            turn: 1,
            action: "test_action".to_owned(),
            title: "Counter".to_owned(),
            brief: "Keep count".to_owned(),
            details: ActionCardFields::new(),
        };
        let mut view = ActionCardView::default();
        view.proposals.insert("card-1".to_owned(), proposal.clone());

        // Pre-act refusals
        assert_eq!(
            check_pre_act(&reg, &view, &card_id, "start", true, true, true),
            PreActDecision::Refused(ActionCardResult::refused(REFUSAL_CLOSING))
        );
        assert_eq!(
            check_pre_act(&reg, &view, &card_id, "start", false, false, true),
            PreActDecision::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT))
        );
        assert_eq!(
            check_pre_act(&reg, &view, &ActionCardId::new("missing").unwrap(), "start", false, true, true),
            PreActDecision::Refused(ActionCardResult::refused(REFUSAL_UNKNOWN))
        );
        assert_eq!(
            check_pre_act(&reg, &view, &card_id, "undeclared", false, true, true),
            PreActDecision::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE))
        );
        assert_eq!(
            check_pre_act(&reg, &view, &card_id, "publish", false, true, false),
            PreActDecision::Refused(ActionCardResult::refused(REFUSAL_ACCESS_DENIED))
        );
        assert!(matches!(
            check_pre_act(&reg, &view, &card_id, "write", false, true, true),
            PreActDecision::Perform { policy, .. } if policy.writes
        ));

        // Perform gate: read-only blocks write, invalid details refuses unavailable
        assert_eq!(
            decide_perform(
                &view,
                ActionCardVerb { global: false, writes: true },
                &proposal,
                true,
                true,
                true,
                true
            ),
            PerformGate::Refused(ActionCardResult::refused(REFUSAL_READ_ONLY))
        );
        assert_eq!(
            decide_perform(&view, ActionCardVerb::default(), &proposal, false, true, true, false),
            PerformGate::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE))
        );
        assert_eq!(
            decide_perform(&view, ActionCardVerb::default(), &proposal, true, true, true, false),
            PerformGate::InvokeKind
        );

        // Dismiss on unstarted card records kind data only if details_valid
        let mut d_data = ActionCardFields::new();
        d_data.insert("choice", JsonValue::String("later".to_owned()));
        let out = decide_dismiss(&view, reg.get("test_action"), &proposal, true, true, true, Some(d_data.clone()));
        assert!(matches!(out, DismissOutcome::RecordAndSettle(ref d) if d.phase == "dismissed" && d.data.is_some()));

        let out_invalid = decide_dismiss(&view, reg.get("test_action"), &proposal, false, true, true, Some(d_data));
        assert!(matches!(out_invalid, DismissOutcome::RecordAndSettle(ref d) if d.phase == "dismissed" && d.data.is_none()));

        // Retired kind can still record decisions; unregistered action cannot
        let other_dec = ActionCardDecision {
            card_id: card_id.clone(),
            action: "other_action".to_owned(),
            phase: "done".to_owned(),
            data: None,
        };
        assert_eq!(
            reg.validate_record(&other_dec).unwrap_err().code,
            ActionCardErrorCode::UnregisteredAction
        );
        assert!(reg.unregister("test_action"));
        let retired_dec = ActionCardDecision {
            card_id: card_id.clone(),
            action: "test_action".to_owned(),
            phase: "interrupted".to_owned(),
            data: None,
        };
        assert!(reg.validate_record(&retired_dec).is_ok());

        // Dismiss on unstarted card whose kind is unregistered works without data
        assert!(matches!(
            decide_dismiss(&view, None, &proposal, true, true, true, None),
            DismissOutcome::RecordAndSettle(ref d) if d.phase == "dismissed" && d.data.is_none()
        ));
        // Recorded open phase without active kind settles instead of dismissing (act.spec.ts:151-167)
        view.decisions.insert(
            "card-1".to_owned(),
            ActionCardDecision {
                card_id: card_id.clone(),
                action: "test_action".to_owned(),
                phase: "failed".to_owned(),
                data: None,
            },
        );
        assert!(matches!(
            decide_dismiss(&view, None, &proposal, true, true, true, None),
            DismissOutcome::AlreadySettled(ref d) if d.phase == "failed"
        ));

        // is_plugin_stopping & skill switch
        assert!(!is_plugin_stopping(
            &[FiberNode { uid: Some(1), state: FiberState::Active }],
            false
        ));
        assert!(is_plugin_stopping(
            &[FiberNode { uid: Some(1), state: FiberState::Active }],
            true
        ));
        assert!(is_plugin_stopping(
            &[
                FiberNode { uid: Some(2), state: FiberState::Active },
                FiberNode { uid: None, state: FiberState::Active },
            ],
            false
        ));
        assert!(is_plugin_stopping(
            &[FiberNode { uid: Some(1), state: FiberState::Unloading }],
            false
        ));
        // Over-deep chain fails closed
        let deep = vec![FiberNode { uid: Some(1), state: FiberState::Active }; MAX_FIBER_CHAIN_DEPTH + 1];
        assert!(is_plugin_stopping(&deep, false));
        assert!(should_list_card_skill(true));
        assert!(!should_list_card_skill(false));
    }

    #[test]
    fn boundaries_json_depth_dos_caps_and_debug_redaction() {
        // JSON recursion depth cap enforced fail-closed
        let deep_open = "[".repeat(MAX_JSON_DEPTH + 1);
        let deep_close = "]".repeat(MAX_JSON_DEPTH + 1);
        let deep_json = format!("{deep_open}{deep_close}");
        assert_eq!(
            parse_json(&deep_json).unwrap_err().code,
            ActionCardErrorCode::JsonDepthExceeded
        );
        assert_eq!(parse_card_fields(&deep_json), None);

        // Surrogate pair decoding & non-ASCII UTF-8 safety
        let emoji = parse_json(r#"{"action":"a","title":"中文\uD83D\uDE00","brief":"ok","details":{"k":"值"}}"#).unwrap();
        assert_eq!(emoji.as_object().unwrap()["title"].as_str(), Some("中文😀"));

        // Oversized fence text rejected without panic
        let huge = "a".repeat(MAX_FENCE_TEXT_BYTES + 1);
        assert_eq!(
            action_card_fences(&huge).unwrap_err().code,
            ActionCardErrorCode::LimitExceeded
        );

        // Debug redacts card IDs, titles, briefs, JSON field keys/values, refusal reasons, status notices
        let cid = ActionCardId::new("SECRET_CARD_ID_01").unwrap();
        let mut fields = ActionCardFields::new();
        fields.insert("SECRET_KEY_02", JsonValue::String("SECRET_VAL_03".to_owned()));
        let proposal = ActionCardProposal {
            card_id: cid.clone(),
            turn: 1,
            action: "demo".to_owned(),
            title: "SECRET_TITLE_04".to_owned(),
            brief: "SECRET_BRIEF_05".to_owned(),
            details: fields.clone(),
        };
        let decision = ActionCardDecision {
            card_id: cid,
            action: "demo".to_owned(),
            phase: "done".to_owned(),
            data: Some(fields),
        };
        let res = ActionCardResult::refused("SECRET_REFUSAL_06");
        let notice = ActionCardStatusNotice {
            through: 1,
            text: "SECRET_NOTICE_07".to_owned(),
        };
        let dbg = format!("{proposal:?} {decision:?} {res:?} {notice:?}");
        for secret in [
            "SECRET_CARD_ID_01",
            "SECRET_KEY_02",
            "SECRET_VAL_03",
            "SECRET_TITLE_04",
            "SECRET_BRIEF_05",
            "SECRET_REFUSAL_06",
            "SECRET_NOTICE_07",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }

    #[test]
    fn extra_boundaries_fences_strict_decisions_json_caps_and_reconcile() {
        // Empty text, lone CR, non-ASCII UTF-8 inside fence, tilde with backtick in info
        assert_eq!(action_card_fences("").unwrap(), Vec::<String>::new());
        assert_eq!(
            action_card_fences("~~~action-card `ok`\n{\"x\":\"中文😀\"}\n~~~\t ").unwrap(),
            vec!["{\"x\":\"中文😀\"}"]
        );

        // Exceeding MAX_FENCES_PER_TEXT rejected fail-closed
        let many_fences = "```action-card\n{}\n```\n".repeat(MAX_FENCES_PER_TEXT + 1);
        assert_eq!(
            action_card_fences(&many_fences).unwrap_err().code,
            ActionCardErrorCode::LimitExceeded
        );

        // Strict decision parsing rejects unknown extra keys and non-object data
        let extra_key = parse_json(r#"{"cardId":"a","action":"act","phase":"done","extra":1}"#).unwrap();
        assert_eq!(parse_decision(&extra_key), None);
        let bad_data = parse_json(r#"{"cardId":"a","action":"act","phase":"done","data":[1]}"#).unwrap();
        assert_eq!(parse_decision(&bad_data), None);

        // encode_json rejects non-finite float and tiny byte budget
        assert_eq!(
            encode_json(&JsonValue::Float(f64::NAN), 100).unwrap_err().code,
            ActionCardErrorCode::InvalidJson
        );
        assert_eq!(
            encode_json(&JsonValue::String("hello".to_owned()), 3).unwrap_err().code,
            ActionCardErrorCode::LimitExceeded
        );

        // Reconcile failure & root closing during reconcile
        let cid = ActionCardId::new("c-rec").unwrap();
        let proposal = ActionCardProposal {
            card_id: cid.clone(),
            turn: 1,
            action: "act".to_owned(),
            title: "T".to_owned(),
            brief: "B".to_owned(),
            details: ActionCardFields::new(),
        };
        let mut view = ActionCardView::default();
        view.proposals.insert("c-rec".to_owned(), proposal.clone());
        let kind = ActionCardKindSpec {
            action: "act".to_owned(),
            verbs: BTreeMap::new(),
            open_phases: vec![],
            status_guidance: None,
            status_fields: None,
        };
        assert_eq!(
            decide_dismiss(&view, Some(&kind), &proposal, true, false, true, None),
            DismissOutcome::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE))
        );
        assert_eq!(
            decide_dismiss(&view, Some(&kind), &proposal, true, true, false, None),
            DismissOutcome::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT))
        );
        assert_eq!(
            decide_perform(&view, ActionCardVerb::default(), &proposal, true, false, true, false),
            PerformGate::Refused(ActionCardResult::refused(REFUSAL_UNAVAILABLE))
        );
        assert_eq!(
            decide_perform(&view, ActionCardVerb::default(), &proposal, true, true, false, false),
            PerformGate::Refused(ActionCardResult::refused(REFUSAL_NOT_LIVE_ROOT))
        );

        // Already dismissed card settles immediately on perform
        let dismissed_dec = ActionCardDecision {
            card_id: cid,
            action: "act".to_owned(),
            phase: DISMISSED_PHASE.to_owned(),
            data: None,
        };
        view.decisions.insert("c-rec".to_owned(), dismissed_dec.clone());
        assert_eq!(
            decide_perform(&view, ActionCardVerb::default(), &proposal, true, true, true, false),
            PerformGate::AlreadyDismissed(dismissed_dec)
        );

        // Empty action / verb / phase rejected on registration
        let mut reg = ActionCardKindRegistry::new();
        assert_eq!(
            reg.register(ActionCardKindSpec {
                action: String::new(),
                verbs: BTreeMap::new(),
                open_phases: vec![],
                status_guidance: None,
                status_fields: None,
            })
            .unwrap_err()
            .code,
            ActionCardErrorCode::InvalidActionName
        );
    }
}
