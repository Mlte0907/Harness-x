//! `harness-user-approval` — Pure-`std` DeepSeek user-approval types, `approvalState` session
//! projection fold, policy notices, and fail-closed pending/settled/timeout/cancelled state
//! machine.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts:1-93`
//!     (`ApprovalRequestId`, `ApprovalOutcome`, `'approval/asked'`, `'approval/decided'`,
//!     `ApprovalRequestEvent`, display-only `displayReason`)
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:1-348`
//!     (`OUTCOMES`, `ApprovalPolicy`, `APPROVAL_POLICIES`, `NEVER_SENTENCE`, `ASK_SENTENCE`,
//!     `POLICY_NOTICE_NAMES`, `ApprovalState`, `approvalStateDefinition`, `setApprovalPolicy`,
//!     `ApprovalService`: turn-enclosure precondition, policy-before-answerers, `setPolicy`
//!     model notice, `agent/paused` + `agent/resumed`, rogue normalization, throwing answerer
//!     containment, abort race discarding late answers/rejections)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/interaction/user-approval/tests/approval.spec.ts:1-590`
//!     - `upstream/dsh/packages/interaction/user-approval/tests/projection.spec.ts:1-239`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure approval state/projection declares zero host caps)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (zero FS/Net/Process/Env/Clock/Cordis I/O; timestamps `now_ms: u64` are caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked deadline addition, bounded registry/fold
//!     DoS caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`UserApprovalError`]; tool names, reasons, localized
//!     display copy, notices, and opaque IDs are redacted in `Debug`)
//! - **Comparison with `crates/harness-caps/src/approval.rs` (M0/M1 seam)**:
//!   - `harness-caps::approval` provides the foundational M0/M1 capability-gate seam
//!     (`ApprovalPolicy`, `ApprovalOutcome`, `ApprovalRequestId`, synchronous `ApprovalAnswerer`
//!     chain, and `ApprovalLogSink`).
//!   - `harness-user-approval` re-exports `harness_caps::{ApprovalOutcome, ApprovalPolicy, ApprovalRequestId}`
//!     (avoiding duplicate vocabulary) and adds the DSH `user-approval` pure logic not present in
//!     `harness-caps`: `approvalState` projection fold (`policy` + `turn_open`), turn-enclosure
//!     precondition, `ApprovalPolicySource::Delegation`, non-persisted `LocalizedDisplayReason`,
//!     `approval:policy` cache-safe context rendering, live `setPolicy` switch-notice planning,
//!     and the explicit fail-closed `ApprovalDecisionMachine` / `ApprovalRegistry` state machine
//!     (Pending / Settled / TimedOut / Cancelled with strict terminal rejection of late decisions
//!     and `agent/paused` + `agent/resumed` lifecycle pairing).
//! - **Known Differences & Deferred (`docs/tasks/M2-batch23.yaml`)**:
//!   - Cordis `Service` registration, scoped `'approval/request'` async waterfall dispatch,
//!     `sessionProjections`/`systemPrompt` live registration, `AbortSignal` listener plumbing,
//!     and `agent.inject()` delivery are deferred to the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod machine;
pub mod projection;
pub mod types;

pub use error::{UserApprovalError, UserApprovalErrorCode, USER_APPROVAL_ERROR_CODES};
pub use machine::{
    ApprovalDecisionMachine, ApprovalRegistry, ApprovalRequestStatus, ApprovalTransition,
    SettlementReason,
};
pub use projection::{
    apply_approval_event, fold_approval_events, plan_set_policy, ApprovalProjectionEvent,
    ApprovalProjectionState, PolicySwitchPlan,
};
pub use types::{
    format_policy_switch_notice, normalize_outcome_str, policy_notice_name, render_policy_context,
    validate_policy_str, AgentPauseEvent, AgentPauseId, ApprovalAuditEvent, ApprovalOutcome,
    ApprovalPolicy, ApprovalPolicySource, ApprovalRequestId, ApprovalRequestInput,
    LocalizedDisplayReason, APPROVAL_OUTCOMES, APPROVAL_POLICIES, ASK_SENTENCE,
    CONTEXT_SECTION_NAME, MAX_FOLD_EVENTS, MAX_LOCALE_ENTRIES, MAX_PENDING_REQUESTS,
    MAX_REASON_BYTES, MAX_TIMEOUT_MS, MAX_TOOL_NAME_BYTES, MESSAGE_SOURCE_KIND, NEVER_SENTENCE,
    POLICY_NOTICE_NAME_ASK, POLICY_NOTICE_NAME_NEVER, PROJECTION_KEY, PROJECTION_STATE_VERSION,
    SERVICE_NAME,
};

/// `harness-user-approval` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use harness_types::{SessionId, ToolCallId};

    use super::*;

    fn open_turn_state(policy: Option<ApprovalPolicy>) -> ApprovalProjectionState {
        ApprovalProjectionState {
            policy,
            turn_open: true,
        }
    }

    #[test]
    fn declared_caps_constants_vocabulary_and_policy_context_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(SERVICE_NAME, "approval");
        assert_eq!(PROJECTION_KEY, "approvalState");
        assert_eq!(PROJECTION_STATE_VERSION, 1);
        assert_eq!(MESSAGE_SOURCE_KIND, "user-approval");
        assert_eq!(CONTEXT_SECTION_NAME, "approval:policy");
        assert_eq!(APPROVAL_POLICIES.len(), 2);
        assert_eq!(APPROVAL_OUTCOMES.len(), 4);

        assert_eq!(USER_APPROVAL_ERROR_CODES.len(), 8);
        for &wire in USER_APPROVAL_ERROR_CODES {
            let parsed = UserApprovalErrorCode::parse(wire).expect("known code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(UserApprovalErrorCode::parse("NOPE"), None);

        assert_eq!(validate_policy_str("ask").unwrap(), ApprovalPolicy::Ask);
        assert_eq!(validate_policy_str("never").unwrap(), ApprovalPolicy::Never);
        assert_eq!(
            validate_policy_str("sometimes").unwrap_err().code,
            UserApprovalErrorCode::InvalidPolicy
        );

        assert_eq!(normalize_outcome_str("allowed-once"), (ApprovalOutcome::AllowedOnce, true));
        assert_eq!(normalize_outcome_str("yolo"), (ApprovalOutcome::Unavailable, false));

        assert_eq!(render_policy_context(None), "");
        assert_eq!(render_policy_context(Some(ApprovalPolicy::Ask)), ASK_SENTENCE);
        assert_eq!(render_policy_context(Some(ApprovalPolicy::Never)), NEVER_SENTENCE);
        assert_eq!(
            format_policy_switch_notice(ApprovalPolicy::Ask, ApprovalPolicy::Never),
            "The user changed the approval policy from \"ask the user for approval\" to \"never ask the user for approval\"."
        );
    }

    #[test]
    fn projection_fold_and_set_policy_plan_match_upstream_spec() {
        // Empty state: override is None, effective defaults to Ask (projection.spec.ts:45-120)
        let s0 = ApprovalProjectionState::init();
        assert_eq!(s0.override_policy(), None);
        assert_eq!(s0.effective_policy(None), ApprovalPolicy::Ask);
        assert_eq!(
            s0.effective_policy(Some(ApprovalPolicy::Never)),
            ApprovalPolicy::Never
        );

        // Duplicate identical events return changed = false (change gate)
        let (s1, c1) = apply_approval_event(s0, ApprovalProjectionEvent::TurnStart);
        assert!(c1 && s1.turn_open);
        let (_, c2) = apply_approval_event(s1, ApprovalProjectionEvent::TurnStart);
        assert!(!c2);
        let (s2, c3) = apply_approval_event(
            s1,
            ApprovalProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
                source: Some(ApprovalPolicySource::Delegation),
            },
        );
        assert!(c3 && s2.policy == Some(ApprovalPolicy::Never));
        let (_, c4) = apply_approval_event(
            s2,
            ApprovalProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
                source: None,
            },
        );
        assert!(!c4);
        let (s3, c5) = apply_approval_event(s2, ApprovalProjectionEvent::TurnEnd);
        assert!(c5 && !s3.turn_open);
        let (_, c6) = apply_approval_event(s3, ApprovalProjectionEvent::TurnEnd);
        assert!(!c6);
        let (_, c7) = apply_approval_event(s3, ApprovalProjectionEvent::Other);
        assert!(!c7);

        // Long history keeps only latest policy and turnOpen
        let mut events = vec![
            ApprovalProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Ask,
                source: None,
            },
            ApprovalProjectionEvent::TurnStart,
        ];
        for _ in 0..50 {
            events.push(ApprovalProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Never,
                source: None,
            });
            events.push(ApprovalProjectionEvent::TurnEnd);
            events.push(ApprovalProjectionEvent::TurnStart);
            events.push(ApprovalProjectionEvent::ApprovalPolicy {
                policy: ApprovalPolicy::Ask,
                source: None,
            });
        }
        let folded = fold_approval_events(&events).unwrap();
        assert_eq!(folded.policy, Some(ApprovalPolicy::Ask));
        assert!(folded.turn_open);

        // plan_set_policy is no-op when effective unchanged, otherwise queues notice
        assert!(plan_set_policy(s0, None, ApprovalPolicy::Ask).is_none());
        let switch = plan_set_policy(s0, None, ApprovalPolicy::Never).unwrap();
        assert_eq!(switch.previous, ApprovalPolicy::Ask);
        assert_eq!(switch.next, ApprovalPolicy::Never);
        assert_eq!(switch.resulting_state.policy, Some(ApprovalPolicy::Never));
        assert_eq!(switch.message_source_kind, "user-approval");
        assert!(switch
            .notice_text
            .contains("from \"ask the user for approval\" to \"never ask the user for approval\""));
        assert!(plan_set_policy(switch.resulting_state, None, ApprovalPolicy::Never).is_none());
    }

    #[test]
    fn machine_enforces_open_turn_never_preabort_pause_and_terminal_rejection() {
        let mut reg = ApprovalRegistry::new();

        // 1. Outside open turn rejected before emitting asked (approval.spec.ts:53-70)
        assert_eq!(
            reg.begin_request(
                &ApprovalRequestInput::new("echo"),
                ApprovalProjectionState::init(),
                None,
                1_000,
            )
            .unwrap_err()
            .code,
            UserApprovalErrorCode::OutsideOpenTurn
        );
        assert!(reg.is_empty());

        // 2. Policy Never settles Rejected immediately without pausing agent
        let (id_never, tr_never) = reg
            .begin_request(
                &ApprovalRequestInput::new("bash"),
                open_turn_state(Some(ApprovalPolicy::Never)),
                None,
                1_000,
            )
            .unwrap();
        assert_eq!(tr_never.outcome, Some(ApprovalOutcome::Rejected));
        assert_eq!(tr_never.audit_events.len(), 2);
        assert!(tr_never.pause_events.is_empty());
        assert!(!reg.get(&id_never).unwrap().is_granted());
        // Terminal state rejects late AllowedOnce (A3)
        assert_eq!(
            reg.decide(&id_never, ApprovalOutcome::AllowedOnce)
                .unwrap_err()
                .code,
            UserApprovalErrorCode::AlreadySettled
        );

        // 3. Pre-aborted signal settles Cancelled immediately without pausing agent
        let (id_pre, tr_pre) = reg
            .begin_request(
                &ApprovalRequestInput::new("bash").with_pre_aborted(true),
                open_turn_state(Some(ApprovalPolicy::Ask)),
                None,
                1_000,
            )
            .unwrap();
        assert_eq!(tr_pre.outcome, Some(ApprovalOutcome::Cancelled));
        assert!(tr_pre.pause_events.is_empty());
        assert!(!reg.get(&id_pre).unwrap().is_granted());
        assert_eq!(
            reg.decide(&id_pre, ApprovalOutcome::AllowedOnce)
                .unwrap_err()
                .code,
            UserApprovalErrorCode::AlreadySettled
        );

        // 4. Normal ask pauses agent, omits display_reason from audit event, settles AllowedOnce
        let mut disp = LocalizedDisplayReason::new("Allow write?");
        disp.locales.insert("zh".to_owned(), "允许写入？".to_owned());
        let req_normal = ApprovalRequestInput::new("write_file")
            .with_call_id(ToolCallId::new("call-1").unwrap())
            .with_reason("needs write")
            .with_display_reason(disp);
        let (id_ok, tr_open) = reg
            .begin_request(&req_normal, open_turn_state(None), None, 2_000)
            .unwrap();
        assert_eq!(tr_open.outcome, None);
        assert_eq!(tr_open.audit_events.len(), 1);
        assert_eq!(tr_open.audit_events[0].event_type(), "approval/asked");
        assert_eq!(tr_open.pause_events.len(), 1);
        assert!(!reg.get(&id_ok).unwrap().is_granted()); // pending is fail-closed

        let tr_dec = reg.decide(&id_ok, ApprovalOutcome::AllowedOnce).unwrap();
        assert_eq!(tr_dec.outcome, Some(ApprovalOutcome::AllowedOnce));
        assert_eq!(tr_dec.audit_events.len(), 1);
        assert_eq!(tr_dec.audit_events[0].event_type(), "approval/decided");
        assert!(matches!(
            tr_dec.pause_events.as_slice(),
            [AgentPauseEvent::Resumed { cancelled: false, .. }]
        ));
        assert!(reg.get(&id_ok).unwrap().is_granted());
        // Duplicate/late decision rejected
        assert_eq!(
            reg.decide(&id_ok, ApprovalOutcome::Rejected).unwrap_err().code,
            UserApprovalErrorCode::AlreadySettled
        );
        assert_eq!(
            reg.abort(&id_ok).unwrap_err().code,
            UserApprovalErrorCode::AlreadySettled
        );

        // 5. Mid-wait abort settles Cancelled and rejects late answer AND late error
        let (id_abort, _) = reg
            .begin_request(
                &ApprovalRequestInput::new("bash"),
                open_turn_state(None),
                None,
                3_000,
            )
            .unwrap();
        let tr_abort = reg.abort(&id_abort).unwrap();
        assert_eq!(tr_abort.outcome, Some(ApprovalOutcome::Cancelled));
        assert!(matches!(
            tr_abort.pause_events.as_slice(),
            [AgentPauseEvent::Resumed { cancelled: true, .. }]
        ));
        assert!(!reg.get(&id_abort).unwrap().is_granted());
        assert_eq!(
            reg.decide(&id_abort, ApprovalOutcome::AllowedOnce)
                .unwrap_err()
                .code,
            UserApprovalErrorCode::AlreadySettled
        );

        // 6. Timeout expires fail-closed Unavailable and rejects late AllowedOnce
        let (id_timed, _) = reg
            .begin_request(
                &ApprovalRequestInput::new("bash").with_timeout_ms(5_000),
                open_turn_state(None),
                None,
                10_000,
            )
            .unwrap();
        assert!(reg.tick_all(14_999).is_empty());
        let expired = reg.tick_all(15_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, id_timed);
        assert_eq!(expired[0].1.outcome, Some(ApprovalOutcome::Unavailable));
        assert!(!reg.get(&id_timed).unwrap().is_granted());
        assert_eq!(
            reg.decide(&id_timed, ApprovalOutcome::AllowedOnce)
                .unwrap_err()
                .code,
            UserApprovalErrorCode::AlreadySettled
        );

        // 7. Rogue answerer outcome normalizes fail-closed to Unavailable
        let (id_rogue, _) = reg
            .begin_request(
                &ApprovalRequestInput::new("bash"),
                open_turn_state(None),
                None,
                20_000,
            )
            .unwrap();
        let tr_rogue = reg.decide_raw(&id_rogue, "allow-forever").unwrap();
        assert_eq!(tr_rogue.outcome, Some(ApprovalOutcome::Unavailable));
        assert!(matches!(
            reg.get(&id_rogue).unwrap().status(),
            ApprovalRequestStatus::Settled {
                outcome: ApprovalOutcome::Unavailable,
                reason: SettlementReason::InvalidAnswererOutcome,
            }
        ));

        // 8. Standalone machine: on_paused_aborted, on_answerer_error, on_no_answerer
        let (mut m_pause, _) = ApprovalDecisionMachine::begin(
            ApprovalRequestId::new("m1").unwrap(),
            &ApprovalRequestInput::new("t"),
            open_turn_state(None),
            None,
            0,
            AgentPauseId::new("p1").unwrap(),
        )
        .unwrap();
        let tr_pa = m_pause.on_paused_aborted().unwrap();
        assert_eq!(tr_pa.outcome, Some(ApprovalOutcome::Cancelled));
        assert_eq!(
            m_pause.on_answerer_error().unwrap_err().code,
            UserApprovalErrorCode::AlreadySettled
        );

        let (mut m_err, _) = ApprovalDecisionMachine::begin(
            ApprovalRequestId::new("m2").unwrap(),
            &ApprovalRequestInput::new("t"),
            open_turn_state(None),
            None,
            0,
            AgentPauseId::new("p2").unwrap(),
        )
        .unwrap();
        assert_eq!(
            m_err.on_answerer_error().unwrap().outcome,
            Some(ApprovalOutcome::Unavailable)
        );
        assert_eq!(
            m_err.tick(100).unwrap_err().code,
            UserApprovalErrorCode::AlreadySettled
        );

        let (mut m_none, _) = ApprovalDecisionMachine::begin(
            ApprovalRequestId::new("m3").unwrap(),
            &ApprovalRequestInput::new("t"),
            open_turn_state(None),
            None,
            0,
            AgentPauseId::new("p3").unwrap(),
        )
        .unwrap();
        assert_eq!(
            m_none.on_no_answerer().unwrap().outcome,
            Some(ApprovalOutcome::Unavailable)
        );
        assert!(reg.prune_settled() > 0);
    }

    #[test]
    fn boundaries_overflow_dos_caps_non_ascii_and_debug_redaction() {
        // Checked timeout overflow fails closed without panic
        let mut reg = ApprovalRegistry::new();
        assert_eq!(
            reg.begin_request(
                &ApprovalRequestInput::new("bash").with_timeout_ms(1),
                open_turn_state(None),
                None,
                u64::MAX,
            )
            .unwrap_err()
            .code,
            UserApprovalErrorCode::InvalidTimeout
        );
        assert_eq!(
            reg.begin_request(
                &ApprovalRequestInput::new("bash").with_timeout_ms(0),
                open_turn_state(None),
                None,
                100,
            )
            .unwrap_err()
            .code,
            UserApprovalErrorCode::InvalidTimeout
        );
        assert_eq!(
            reg.begin_request(
                &ApprovalRequestInput::new("   "),
                open_turn_state(None),
                None,
                100,
            )
            .unwrap_err()
            .code,
            UserApprovalErrorCode::InvalidRequest
        );

        // Non-ASCII tool name & reason accepted cleanly
        let (id_zh, _) = reg
            .begin_request(
                &ApprovalRequestInput::new("工具🔧").with_reason("需要访问文件🚀"),
                open_turn_state(None),
                None,
                100,
            )
            .unwrap();
        assert_eq!(
            reg.decide(&id_zh, ApprovalOutcome::Rejected).unwrap().outcome,
            Some(ApprovalOutcome::Rejected)
        );

        // Unknown request id fails closed
        assert_eq!(
            reg.decide(
                &ApprovalRequestId::new("nonexistent").unwrap(),
                ApprovalOutcome::AllowedOnce,
            )
            .unwrap_err()
            .code,
            UserApprovalErrorCode::UnknownRequest
        );

        // Registry capacity cap enforced
        let mut capped = ApprovalRegistry::new();
        for _ in 0..MAX_PENDING_REQUESTS {
            capped
                .begin_request(
                    &ApprovalRequestInput::new("t"),
                    open_turn_state(None),
                    None,
                    0,
                )
                .unwrap();
        }
        assert_eq!(
            capped
                .begin_request(
                    &ApprovalRequestInput::new("t"),
                    open_turn_state(None),
                    None,
                    0,
                )
                .unwrap_err()
                .code,
            UserApprovalErrorCode::LimitExceeded
        );

        // Full-field Debug redaction across all public types
        let mut disp = LocalizedDisplayReason::new("SECRET_DISP_EN_01");
        disp.locales
            .insert("zh".to_owned(), "SECRET_DISP_ZH_02".to_owned());
        let req = ApprovalRequestInput::new("SECRET_TOOL_03")
            .with_call_id(ToolCallId::new("SECRET_CALL_04").unwrap())
            .with_reason("SECRET_REASON_05")
            .with_display_reason(disp)
            .with_session_id(SessionId::new("SECRET_SESS_06").unwrap());
        let pid = AgentPauseId::new("SECRET_PAUSE_07").unwrap();
        let aid = ApprovalRequestId::new("SECRET_REQ_08").unwrap();
        let (machine, tr) = ApprovalDecisionMachine::begin(
            aid.clone(),
            &req,
            open_turn_state(None),
            None,
            100,
            pid.clone(),
        )
        .unwrap();
        let plan = plan_set_policy(
            ApprovalProjectionState::init(),
            None,
            ApprovalPolicy::Never,
        )
        .unwrap();
        let err = UserApprovalError::new(
            UserApprovalErrorCode::InvalidRequest,
            "SECRET_ERR_MSG_09",
            "expected",
            "found",
            "test",
            "hint",
        );
        let dbg = format!(
            "{req:?} {pid:?} {machine:?} {tr:?} {:?} {:?} {plan:?} {err:?}",
            tr.audit_events, tr.pause_events
        );
        for secret in [
            "SECRET_DISP_EN_01",
            "SECRET_DISP_ZH_02",
            "SECRET_TOOL_03",
            "SECRET_CALL_04",
            "SECRET_REASON_05",
            "SECRET_SESS_06",
            "SECRET_PAUSE_07",
            "SECRET_REQ_08",
            "SECRET_ERR_MSG_09",
            "never ask the user",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }
}
