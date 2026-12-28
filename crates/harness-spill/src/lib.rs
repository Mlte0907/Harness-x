//! `harness-spill` — Pure-`std` DeepSeek spill storage seam vocabulary, spill-policy notice
//! formatting/recognition, ordered head/tail multimodal retention, and policy decision logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill/src/types.ts:1-80`
//!     (`SpillLocator`, `SpillOwner`, `SpillSource`, `SaveTextSpill`, `SpillRef`)
//!   - `upstream/dsh/packages/spill/spill/src/index.ts:1-49` (`SpillStore`, `spillStore` seam)
//!   - `upstream/dsh/packages/spill/spill-policy/src/types.ts:1-26` (`SpillPolicyExec`)
//!   - `upstream/dsh/packages/spill/spill-policy/src/notice.ts:1-59`
//!     (`formatSpillNotice`, `hasSpillNotice`, `isOmission`)
//!   - `upstream/dsh/packages/spill/spill-policy/src/retention.ts:1-104`
//!     (`RetainableBlock`, `RetainedContent`, `retainContent`, `fitText`, `textSlice`)
//!   - `upstream/dsh/packages/spill/spill-policy/src/index.ts:1-157`
//!     (`Config`, `name`, `inject`, `GAP`, `retainable`, `pricing`, `fullText`, `bound`,
//!     `tools/post-execute` skip/PTC forwarding rules, adjacent text merging)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:13-16,374-383`
//!     (`Omitted`, `describeOmitted`)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/spill/spill/tests/service.spec.ts:1-61`
//!     - `upstream/dsh/packages/spill/spill-policy/tests/notice.spec.ts:1-56`
//!     - `upstream/dsh/packages/spill/spill-policy/tests/retention.spec.ts:1-71`
//!     - `upstream/dsh/packages/spill/spill-policy/tests/spill-policy.spec.ts:130-563`
//!     - `upstream/dsh/packages/spill/spill-policy/tests/multimodal.spec.ts:110-244`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `SpillErrorCode`, `SpillSource`,
//!     `Omitted`, `RetainableBlock`, `ContentBlock`, `SpillLabel`, `SpillOutcome`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env/clock/Cordis I/O; spill store, pricing calculator, text
//!     estimator, and readonly attachment paths are all caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 char-boundary safe head/tail cuts, linear
//!     O(N) notice scanner without regex backtracking, checked/saturating arithmetic, DoS caps,
//!     zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`SpillError`]; locators, retrieval hints, tool
//!     content, suggested names, labels, session IDs, and call IDs are redacted from `Debug` and
//!     error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch21.yaml`)**:
//!   - `spill-local` (disk store, private file creation, cleanup period deletion) and Cordis
//!     `tools/post-execute` / `tools/ptc-dispatch-log` live event wiring are deferred to the
//!     host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod notice;
pub mod policy;
pub mod retention;
pub mod types;

pub use error::{SpillError, SpillErrorCode, SPILL_ERROR_CODES};
pub use notice::{describe_omitted_bytes, format_spill_notice, has_spill_notice, Omitted};
pub use policy::{
    apply_spill_policy, format_image_recovery_marker, is_retainable, merge_adjacent_text_blocks,
    render_full_text, should_forward_ptc_omitted_image_context, should_skip_post_execute,
    ContentBlock, ImageTokenPrice, SpillLabel, SpillOutcome, SPILL_GAP_TEXT,
};
pub use retention::{retain_content, RetainableBlock, RetainedContent};
pub use types::{
    SaveTextSpill, SpillLocator, SpillOwner, SpillPolicyConfig, SpillPolicyExec, SpillRef,
    SpillSource, SpillStore, MAX_BLOCKS_PER_RESULT, MAX_LABEL_BYTES, MAX_LOCATOR_BYTES,
    MAX_RETRIEVAL_HINT_BYTES, MAX_SAFE_JS_INTEGER, MAX_SPILL_CONTENT_BYTES,
    MAX_SUGGESTED_NAME_BYTES, MAX_TOOL_NAME_BYTES, POLICY_INJECT_SERVICES, POLICY_PLUGIN_NAME,
    SPILL_SERVICE_NAME,
};

/// `harness-spill` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_attachment::{AttachmentId, ImageAttachmentRef, ImageMediaType};
    use harness_types::{SessionId, ToolCallId};

    struct StubStore {
        saves: Vec<SaveTextSpill>,
        fail: bool,
    }

    impl StubStore {
        fn new() -> Self {
            Self {
                saves: Vec::new(),
                fail: false,
            }
        }
    }

    impl SpillStore for StubStore {
        fn save_text(&mut self, input: &SaveTextSpill) -> Result<SpillRef, SpillError> {
            if self.fail {
                return Err(SpillError::new(
                    SpillErrorCode::SaveFailed,
                    "disk full",
                    "writable spill store",
                    "simulated ENOSPC",
                    "test::StubStore::save_text",
                    "free disk space",
                ));
            }
            self.saves.push(input.clone());
            Ok(SpillRef {
                locator: SpillLocator::new(format!("/spill/{}", input.suggested_name))?,
                bytes: input.content.len() as u64,
                retrieval_hint: "Use the stub retrieval path.".to_owned(),
            })
        }
    }

    fn sample_image(ch: char) -> ImageAttachmentRef {
        ImageAttachmentRef {
            attachment_id: AttachmentId::new(format!(
                "sha256:{}",
                ch.to_string().repeat(64)
            ))
            .unwrap(),
            media_type: ImageMediaType::Png,
            bytes: 1,
            width: 1,
            height: 1,
            coordinate_space: None,
            name: None,
            original_dimensions: None,
        }
    }

    fn text_block(s: &str) -> RetainableBlock {
        RetainableBlock::Text(s.to_owned())
    }

    fn image_block(ch: char) -> RetainableBlock {
        RetainableBlock::Image {
            attachment: sample_image(ch),
        }
    }

    /// UTF-16 code unit length matching JS `string.length` used in `retention.spec.ts:12`.
    fn utf16_price(block: &RetainableBlock) -> u64 {
        match block {
            RetainableBlock::Text(t) => t.encode_utf16().count() as u64,
            RetainableBlock::Image { .. } => 2,
        }
    }

    /// Rough character/4 heuristic mirroring `estimateContent` for policy unit tests.
    fn simple_token_estimate(text: &str) -> u64 {
        (text.len() as u64).div_ceil(4)
    }

    #[test]
    fn declared_caps_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(SPILL_SERVICE_NAME, "spillStore");
        assert_eq!(POLICY_PLUGIN_NAME, "spill-policy");
        assert_eq!(POLICY_INJECT_SERVICES, ["tools"]);
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        assert_eq!(SPILL_ERROR_CODES.len(), 11);
        for wire in SPILL_ERROR_CODES {
            let parsed = SpillErrorCode::parse(wire).expect("known spill code");
            assert_eq!(parsed.as_str(), wire);
            assert_eq!(parsed.to_string(), wire);
        }
        assert_eq!(SpillErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn persisted_spill_notice_formatting_and_recognition_match_upstream_spec() {
        let loc = SpillLocator::new("/spill/output.txt").unwrap();
        let hint = "Read the file.";

        // Historical spelling preserved verbatim (notice.spec.ts:8-13)
        let historical =
            "(Omitted 50000 bytes. Full formatted result stored at: /spill/output.txt. Read the file.)";
        assert_eq!(
            format_spill_notice(Omitted::Exact(50_000), &loc, hint, 0),
            historical
        );
        assert!(has_spill_notice(historical));
        assert!(has_spill_notice(&format!(
            "failed\n[exit code: 7]\n\n{historical}"
        )));

        // Every producer omission form recognized (notice.spec.ts:15-21)
        for omitted in [Omitted::None, Omitted::Unknown, Omitted::Exact(0)] {
            let n = format_spill_notice(omitted, &loc, hint, 0);
            assert!(has_spill_notice(&n), "notice-only failed: {n}");
            assert!(has_spill_notice(&format!("preview\n\n{n}")));
        }

        // Whole-image omissions & strict integer validation (notice.spec.ts:23-29)
        let img_notice = format_spill_notice(Omitted::Exact(12), &loc, hint, 2);
        assert!(img_notice.contains("Omitted 12 bytes. Omitted 2 images."));
        assert!(has_spill_notice(&img_notice));
        assert!(!has_spill_notice(&img_notice.replace("2 images", "02 images")));
        assert!(!has_spill_notice(
            &img_notice.replace("2 images", "9007199254740992 images")
        ));

        // Opaque locator and retrieval text with non-ASCII, parens, newlines (notice.spec.ts:31-36)
        let opaque_loc = SpillLocator::new("/spill/报告 (1).txt").unwrap();
        let opaque_notice = format_spill_notice(
            Omitted::Exact(42),
            &opaque_loc,
            "Read it.\n\n(additional guidance)",
            0,
        );
        assert!(has_spill_notice(&opaque_notice));
        assert!(has_spill_notice(&format!("preview\n\n{opaque_notice}")));

        // 20,000 repeated non-notice prefixes scanned cleanly in linear time (notice.spec.ts:38-43)
        let prefix = "\n\n(ordinary output".repeat(20_000);
        assert!(!has_spill_notice(&format!("{prefix})")));
        let valid = format_spill_notice(Omitted::Exact(42), &loc, hint, 0);
        assert!(has_spill_notice(&format!("{prefix}\n\n{valid}")));

        // Reject ordinary, partial, non-final, and malformed notice text (notice.spec.ts:45-55)
        for bad in [
            String::new(),
            "ordinary output)".to_owned(),
            "(ordinary output)".to_owned(),
            "\n\n(ordinary output)".to_owned(),
            format!("prefix{valid}"),
            valid[..valid.len() - 1].to_owned(),
            format!("{valid}\nother output"),
            valid.replace("42", "-1"),
            valid.replace("42", "1.5"),
            valid.replace("42", "0042"),
            valid.replace("Omitted", "Ignored"),
            valid.replace(". Read the file.", ""),
        ] {
            assert!(!has_spill_notice(&bad), "unexpectedly matched: {bad}");
        }
    }

    #[test]
    fn ordered_mixed_content_retention_matches_all_upstream_spec_cases() {
        // Keep both end images around truncated middle text (retention.spec.ts:15-22)
        let first = image_block('a');
        let last = image_block('b');
        let res = retain_content(
            &[
                text_block("AA"),
                first.clone(),
                text_block("B1B2B3B4B5"),
                last.clone(),
                text_block("CC"),
            ],
            12,
            utf16_price,
        );
        assert_eq!(
            res,
            RetainedContent {
                head: vec![text_block("AA"), first, text_block("B1")],
                tail: vec![text_block("B5"), last, text_block("CC")],
                omitted_bytes: 6,
                omitted_images: 0,
            }
        );

        // Omit middle image together with surrounding middle text (retention.spec.ts:24-29)
        let res = retain_content(
            &[
                text_block(&"A".repeat(20)),
                image_block('a'),
                text_block(&"C".repeat(20)),
            ],
            10,
            utf16_price,
        );
        assert_eq!(
            res,
            RetainedContent {
                head: vec![text_block("AAAAA")],
                tail: vec![text_block("CCCCC")],
                omitted_bytes: 30,
                omitted_images: 1,
            }
        );

        // Do not cross an image that cannot fit wholly at a retained boundary (retention.spec.ts:31-35)
        let res = retain_content(
            &[text_block("A"), image_block('a'), text_block("B")],
            6,
            |b| match b {
                RetainableBlock::Image { .. } => 5,
                _ => utf16_price(b),
            },
        );
        assert_eq!(
            res,
            RetainedContent {
                head: vec![text_block("A")],
                tail: vec![text_block("B")],
                omitted_bytes: 0,
                omitted_images: 1,
            }
        );

        // Never duplicate overlapping head and tail content (retention.spec.ts:37-42)
        let res = retain_content(
            &[text_block("AB"), image_block('a'), text_block("CD")],
            100,
            utf16_price,
        );
        let mut combined = res.head.clone();
        combined.extend(res.tail.clone());
        assert_eq!(
            combined,
            vec![text_block("AB"), image_block('a'), text_block("CD")]
        );
        assert_eq!(res.omitted_bytes, 0);
        assert_eq!(res.omitted_images, 0);

        // Omit everything when budget is 0 (retention.spec.ts:44-48)
        let res = retain_content(&[text_block("雪"), image_block('a')], 0, utf16_price);
        assert_eq!(
            res,
            RetainedContent {
                head: vec![],
                tail: vec![],
                omitted_bytes: 3,
                omitted_images: 1,
            }
        );

        // Framing cost exceeds remaining budget (retention.spec.ts:50-54)
        let res = retain_content(&[text_block("ABC")], 4, |b| match b {
            RetainableBlock::Text(t) => (t.len() as u64) + 4,
            _ => 2,
        });
        assert_eq!(
            res,
            RetainedContent {
                head: vec![],
                tail: vec![],
                omitted_bytes: 3,
                omitted_images: 0,
            }
        );

        // Drops incomplete surrogate pair / multi-byte emoji at prefix (retention.spec.ts:56-61)
        let res = retain_content(&[text_block("A😀middleZ")], 4, utf16_price);
        assert_eq!(res.head, vec![text_block("A")]);
        assert_eq!(res.tail, vec![text_block("eZ")]);
        assert_eq!(res.omitted_bytes, "😀middl".len() as u64);

        // Never splits emoji at either end (retention.spec.ts:63-68)
        let res = retain_content(&[text_block("A😀middle😀Z")], 5, utf16_price);
        assert_eq!(res.head, vec![text_block("A😀")]);
        assert_eq!(res.tail, vec![text_block("Z")]);
        assert_eq!(res.omitted_bytes, "middle😀".len() as u64);

        // Empty content and u64::MAX budget never underflow or panic
        let empty = retain_content(&[], 10, utf16_price);
        assert_eq!(empty.omitted_bytes, 0);
        assert_eq!(empty.omitted_images, 0);
        let max_budget = retain_content(&[text_block("hello")], u64::MAX, utf16_price);
        assert_eq!(max_budget.head, vec![text_block("hello")]);
        assert_eq!(max_budget.omitted_bytes, 0);
    }

    #[test]
    fn config_validation_and_policy_orchestration_match_upstream_spec() {
        // Config validation (spill-policy.spec.ts:153-162)
        assert!(!SpillPolicyConfig::from_raw(None).unwrap().is_enabled());
        assert_eq!(
            SpillPolicyConfig::from_raw(Some(0.0)).unwrap().max_inline_tokens,
            Some(0)
        );
        for bad in [-1.0, 1.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY, 9_007_199_254_740_992.0]
        {
            assert_eq!(
                SpillPolicyConfig::from_raw(Some(bad)).unwrap_err().code,
                SpillErrorCode::InvalidConfig
            );
        }

        // Skip & PTC forwarding rules (spill-policy.spec.ts:257-263, 421-436; multimodal.spec.ts:188-243)
        assert!(should_skip_post_execute("read", false, false, false));
        assert!(should_skip_post_execute("big", true, false, false));
        assert!(should_skip_post_execute("nested", false, true, false));
        assert!(!should_skip_post_execute("nested", false, true, true));
        assert!(!should_skip_post_execute("big", false, false, false));

        assert!(should_forward_ptc_omitted_image_context(
            true,
            false,
            true,
            &[text_block("omitted notice")]
        ));
        assert!(!should_forward_ptc_omitted_image_context(
            true,
            true,
            true,
            &[text_block("omitted notice")]
        ));
        assert!(!should_forward_ptc_omitted_image_context(
            true,
            false,
            true,
            &[image_block('a')]
        ));

        let exec_with_owner = SpillPolicyExec {
            session_id: Some(SessionId::new("s1").unwrap()),
        };
        let call_id = ToolCallId::new("call-big").unwrap();

        // Oversized plain-text replacement (spill-policy.spec.ts:166-187)
        let mut store = StubStore::new();
        let body = format!("{}{}", "HEAD".repeat(200), "TAIL".repeat(200));
        let outcome = apply_spill_policy(
            SpillPolicyConfig::new(Some(64)).unwrap(),
            &exec_with_owner,
            "big",
            &call_id,
            SpillLabel::Result,
            &[ContentBlock::Text(body.clone())],
            Some(&mut store),
            simple_token_estimate,
            |_| Some(vec![]),
            |_| None,
        );
        match outcome {
            SpillOutcome::Spilled {
                spill_ref,
                content,
                omitted_bytes,
                omitted_images,
            } => {
                assert_eq!(spill_ref.locator.as_str(), "/spill/big.txt");
                assert_eq!(store.saves.len(), 1);
                assert_eq!(store.saves[0].content, body);
                assert_eq!(store.saves[0].suggested_name, "big.txt");
                assert_eq!(content.len(), 1); // adjacent text merged
                let RetainableBlock::Text(rendered) = &content[0] else {
                    panic!("expected merged text block");
                };
                assert!(rendered.starts_with("HEAD"));
                assert!(rendered.contains("Full formatted result stored at: /spill/big.txt"));
                assert!(has_spill_notice(rendered));
                assert!(simple_token_estimate(rendered) <= 64);
                assert!(omitted_bytes > 0);
                assert_eq!(omitted_images, 0);
            }
            other => panic!("expected Spilled, got {other:?}"),
        }

        // Notice alone exceeds tiny cap -> KeptInlineFallback (spill-policy.spec.ts:189-199)
        let mut store2 = StubStore::new();
        let tiny_cap = apply_spill_policy(
            SpillPolicyConfig::new(Some(4)).unwrap(),
            &exec_with_owner,
            "big",
            &call_id,
            SpillLabel::Result,
            &[ContentBlock::Text("x".repeat(500))],
            Some(&mut store2),
            simple_token_estimate,
            |_| Some(vec![]),
            |_| None,
        );
        assert!(matches!(
            tiny_cap,
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::NoticeExceedsBudget
        ));

        // Small result & unsupported block -> NotNeeded (spill-policy.spec.ts:201-223)
        let mut store3 = StubStore::new();
        assert_eq!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(1000)).unwrap(),
                &exec_with_owner,
                "small",
                &call_id,
                SpillLabel::Result,
                &[ContentBlock::Text("tiny".to_owned())],
                Some(&mut store3),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::NotNeeded
        );
        assert_eq!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(5)).unwrap(),
                &exec_with_owner,
                "mixed",
                &call_id,
                SpillLabel::Result,
                &[
                    ContentBlock::Text("x".repeat(100)),
                    ContentBlock::Unsupported {
                        kind: "reasoning".to_owned(),
                    },
                ],
                Some(&mut store3),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::NotNeeded
        );

        // Best-effort fallbacks: saveText failure, missing store, missing owner (spill-policy.spec.ts:440-467)
        store3.fail = true;
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(10)).unwrap(),
                &exec_with_owner,
                "big",
                &call_id,
                SpillLabel::Result,
                &[ContentBlock::Text("x".repeat(1000))],
                Some(&mut store3),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::SaveFailed
        ));
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(10)).unwrap(),
                &exec_with_owner,
                "big",
                &call_id,
                SpillLabel::Result,
                &[ContentBlock::Text("x".repeat(1000))],
                None::<&mut StubStore>,
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::StoreUnavailable
        ));
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(10)).unwrap(),
                &SpillPolicyExec { session_id: None },
                "big",
                &call_id,
                SpillLabel::Result,
                &[ContentBlock::Text("x".repeat(1000))],
                Some(&mut StubStore::new()),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::MissingSessionOwner
        ));
    }

    #[test]
    fn multimodal_spill_recovery_markers_and_pricing_fallbacks() {
        let exec_with_owner = SpillPolicyExec {
            session_id: Some(SessionId::new("mixed-spill").unwrap()),
        };
        let call_id = ToolCallId::new("mixed-call").unwrap();
        let img = sample_image('a');

        // Missing image pricing -> KeptInlineFallback (multimodal.spec.ts:151-158)
        let mut store = StubStore::new();
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(200)).unwrap(),
                &exec_with_owner,
                "inspect",
                &call_id,
                SpillLabel::Result,
                &[
                    ContentBlock::Text("A".repeat(4000)),
                    ContentBlock::Image {
                        attachment: img.clone()
                    },
                ],
                Some(&mut store),
                simple_token_estimate,
                |_| None,
                |_| Some("/readonly/img.png".to_owned()),
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::MissingImagePricing
        ));

        // Inconsistent occurrence count -> KeptInlineFallback (multimodal.spec.ts:179-186)
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(200)).unwrap(),
                &exec_with_owner,
                "inspect",
                &call_id,
                SpillLabel::Result,
                &[
                    ContentBlock::Text("A".repeat(4000)),
                    ContentBlock::Image {
                        attachment: img.clone()
                    },
                ],
                Some(&mut store),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| Some("/readonly/img.png".to_owned()),
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::InconsistentImagePricing
        ));

        // Missing readable attachment path -> KeptInlineFallback (multimodal.spec.ts:142-149)
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(200)).unwrap(),
                &exec_with_owner,
                "inspect",
                &call_id,
                SpillLabel::Result,
                &[
                    ContentBlock::Text("A".repeat(4000)),
                    ContentBlock::Image {
                        attachment: img.clone()
                    },
                ],
                Some(&mut store),
                simple_token_estimate,
                |imgs| Some(
                    imgs.iter()
                        .map(|_| ImageTokenPrice {
                            visual_tokens: 50,
                            descriptor_text: String::new(),
                        })
                        .collect()
                ),
                |_| None,
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::MissingImageAccess
        ));

        // Omitted middle image writes JSON-escaped recovery marker into spilled file (multimodal.spec.ts:133-140)
        let mut store = StubStore::new();
        let outcome = apply_spill_policy(
            SpillPolicyConfig::new(Some(200)).unwrap(),
            &exec_with_owner,
            "inspect",
            &call_id,
            SpillLabel::Result,
            &[
                ContentBlock::Text("A".repeat(4000)),
                ContentBlock::Image { attachment: img },
                ContentBlock::Text("C".repeat(4000)),
            ],
            Some(&mut store),
            simple_token_estimate,
            |imgs| {
                Some(
                    imgs.iter()
                        .map(|_| ImageTokenPrice {
                            visual_tokens: 50,
                            descriptor_text: String::new(),
                        })
                        .collect(),
                )
            },
            |_| Some("/ro/shot \"1\".png".to_owned()),
        );
        match outcome {
            SpillOutcome::Spilled {
                content,
                omitted_images,
                ..
            } => {
                assert_eq!(omitted_images, 1);
                assert_eq!(store.saves.len(), 1);
                assert!(store.saves[0].content.contains(
                    "\n[Image: \"/ro/shot \\\"1\\\".png\"; image/png; 1x1. Use read_image to view it.]\n"
                ));
                let RetainableBlock::Text(rendered) = &content[0] else {
                    panic!("expected text-only preview");
                };
                assert!(rendered.contains("Omitted 1 images."));
            }
            other => panic!("expected Spilled, got {other:?}"),
        }
    }

    #[test]
    fn boundaries_dos_caps_and_debug_redaction() {
        // Locator rejects empty and oversized
        assert_eq!(
            SpillLocator::new("").unwrap_err().code,
            SpillErrorCode::InvalidLocator
        );
        assert_eq!(
            SpillLocator::new("x".repeat(MAX_LOCATOR_BYTES + 1))
                .unwrap_err()
                .code,
            SpillErrorCode::InvalidLocator
        );

        // Debug redacts locators, retrieval hints, tool names, session IDs, call IDs, labels, content
        let loc = SpillLocator::new("/secret/dir/SECRET_LOCATOR_99.txt").unwrap();
        let spill_ref = SpillRef {
            locator: loc,
            bytes: 12,
            retrieval_hint: "SECRET_HINT_88".to_owned(),
        };
        let req = SaveTextSpill {
            owner: SpillOwner {
                session_id: SessionId::new("SECRET_SESSION_77").unwrap(),
            },
            source: SpillSource::Tool {
                tool_name: "SECRET_TOOL_66".to_owned(),
                call_id: ToolCallId::new("SECRET_CALL_55").unwrap(),
                label: "SECRET_LABEL_44".to_owned(),
            },
            suggested_name: "SECRET_FILE_33.txt".to_owned(),
            content: "SECRET_BODY_22".to_owned(),
        };
        let block = ContentBlock::Text("SECRET_TEXT_11".to_owned());
        let exec = SpillPolicyExec {
            session_id: Some(SessionId::new("SECRET_EXEC_00").unwrap()),
        };
        let dbg = format!("{spill_ref:?} {req:?} {block:?} {exec:?}");
        for secret in [
            "SECRET_LOCATOR_99",
            "SECRET_HINT_88",
            "SECRET_SESSION_77",
            "SECRET_TOOL_66",
            "SECRET_CALL_55",
            "SECRET_LABEL_44",
            "SECRET_FILE_33",
            "SECRET_BODY_22",
            "SECRET_TEXT_11",
            "SECRET_EXEC_00",
        ] {
            assert!(!dbg.contains(secret), "leaked {secret} in Debug: {dbg}");
        }
    }

    #[test]
    fn extra_boundaries_utf8_cuts_overflow_and_request_validation() {
        // UTF-8 byte-priced retention never splits CJK/emoji scalar values across tiny budgets
        let cjk = "中文😀测试";
        for budget in 0..=cjk.len() as u64 {
            let r = retain_content(&[text_block(cjk)], budget, |b| match b {
                RetainableBlock::Text(t) => t.len() as u64,
                RetainableBlock::Image { .. } => 10,
            });
            let head_len: usize = r
                .head
                .iter()
                .map(|b| match b {
                    RetainableBlock::Text(t) => t.len(),
                    _ => 0,
                })
                .sum();
            let tail_len: usize = r
                .tail
                .iter()
                .map(|b| match b {
                    RetainableBlock::Text(t) => t.len(),
                    _ => 0,
                })
                .sum();
            assert!((head_len + tail_len) as u64 <= budget);
            assert_eq!(
                head_len + tail_len + (r.omitted_bytes as usize),
                cjk.len()
            );
        }

        // Duplicate image references receive independent per-occurrence pricing
        let exec = SpillPolicyExec {
            session_id: Some(SessionId::new("dup-sess").unwrap()),
        };
        let call_id = ToolCallId::new("dup-call").unwrap();
        let img = sample_image('d');
        let mut store = StubStore::new();
        let outcome = apply_spill_policy(
            SpillPolicyConfig::new(Some(100)).unwrap(),
            &exec,
            "dup",
            &call_id,
            SpillLabel::Dispatch,
            &[
                ContentBlock::Image {
                    attachment: img.clone(),
                },
                ContentBlock::Image {
                    attachment: img.clone(),
                },
            ],
            Some(&mut store),
            simple_token_estimate,
            |imgs| {
                assert_eq!(imgs.len(), 2);
                Some(vec![
                    ImageTokenPrice {
                        visual_tokens: 20,
                        descriptor_text: String::new(),
                    },
                    ImageTokenPrice {
                        visual_tokens: 90,
                        descriptor_text: String::new(),
                    },
                ])
            },
            |_| Some("/ro/dup.png".to_owned()),
        );
        match outcome {
            SpillOutcome::Spilled {
                content,
                omitted_images,
                ..
            } => {
                // Head keeps first (cost 20 <= half budget), tail drops second (cost 90 > half budget)
                assert_eq!(omitted_images, 1);
                assert!(content
                    .iter()
                    .any(|b| matches!(b, RetainableBlock::Image { .. })));
            }
            other => panic!("expected Spilled, got {other:?}"),
        }

        // Overflowing ImageTokenPrice degrades cleanly to KeptInlineFallback without panic
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(100)).unwrap(),
                &exec,
                "ovf",
                &call_id,
                SpillLabel::Result,
                &[ContentBlock::Image {
                    attachment: img.clone()
                }],
                Some(&mut store),
                simple_token_estimate,
                |_| Some(vec![ImageTokenPrice {
                    visual_tokens: u64::MAX,
                    descriptor_text: "abcd".to_owned(),
                }]),
                |_| Some("/ro/img.png".to_owned()),
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::LimitExceeded
        ));

        // Oversized block list degrades cleanly without panic
        let too_many_blocks: Vec<ContentBlock> = (0..=MAX_BLOCKS_PER_RESULT)
            .map(|_| ContentBlock::Text(String::new()))
            .collect();
        assert!(matches!(
            apply_spill_policy(
                SpillPolicyConfig::new(Some(100)).unwrap(),
                &exec,
                "many",
                &call_id,
                SpillLabel::Result,
                &too_many_blocks,
                Some(&mut store),
                simple_token_estimate,
                |_| Some(vec![]),
                |_| None,
            ),
            SpillOutcome::KeptInlineFallback { ref reason }
                if reason.code == SpillErrorCode::LimitExceeded
        ));

        // SaveTextSpill & SpillRef validation + SessionReference Debug redaction
        let bad_req = SaveTextSpill {
            owner: SpillOwner {
                session_id: SessionId::new("s1").unwrap(),
            },
            source: SpillSource::SessionReference {
                session_id: SessionId::new("SECRET_SRC_SESS").unwrap(),
                label: "SECRET_SRC_LABEL".to_owned(),
            },
            suggested_name: String::new(),
            content: "ok".to_owned(),
        };
        assert_eq!(bad_req.source.kind(), "session-reference");
        assert_eq!(
            bad_req.validate().unwrap_err().code,
            SpillErrorCode::InvalidRequest
        );
        let src_dbg = format!("{:?}", bad_req.source);
        assert!(!src_dbg.contains("SECRET_SRC_SESS"));
        assert!(!src_dbg.contains("SECRET_SRC_LABEL"));

        let bad_ref = SpillRef {
            locator: SpillLocator::new("/ok").unwrap(),
            bytes: 1,
            retrieval_hint: "h".repeat(MAX_RETRIEVAL_HINT_BYTES + 1),
        };
        assert_eq!(
            bad_ref.validate().unwrap_err().code,
            SpillErrorCode::InvalidRequest
        );
    }
}
