//! Pure spill-policy decision, multimodal recovery rendering, and best-effort retention logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill-policy/src/index.ts:38-157`
//!     (`retainable`, `GAP`, `pricing`, `fullText`, `bound`, `tools/post-execute` skip/PTC
//!     forwarding rules, adjacent text merging, best-effort fallback)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/spill/spill-policy/tests/spill-policy.spec.ts:130-563`
//!     - `upstream/dsh/packages/spill/spill-policy/tests/multimodal.spec.ts:110-244`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `ContentBlock`, `SpillLabel`,
//!     `SpillOutcome`)
//!   - `upstream/blood-guide/effects.txt:5-23` (pure `std`: spill backend, text token estimator,
//!     image pricing calculator, and attachment readonly-path resolver are all caller-injected)
//!   - `AGENTS.md` §6 (manual `Debug` redacts text content and descriptor text)

use std::fmt;

use harness_attachment::ImageAttachmentRef;
use harness_types::{json_escape, ToolCallId};

use crate::error::{SpillError, SpillErrorCode};
use crate::notice::{format_spill_notice, Omitted};
use crate::retention::{retain_content_indexed, RetainableBlock};
use crate::types::{
    SaveTextSpill, SpillOwner, SpillPolicyConfig, SpillPolicyExec, SpillRef, SpillSource,
    SpillStore, MAX_BLOCKS_PER_RESULT, MAX_SPILL_CONTENT_BYTES,
};

/// Gap marker inserted between retained head and tail blocks (`spill-policy/src/index.ts:42`).
pub const SPILL_GAP_TEXT: &str = "\n\n[...]\n\n";

/// Artifact label for a spilled tool output (`spill-policy/src/index.ts:91`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpillLabel {
    /// Outer tool result (`"result"`).
    Result,
    /// PTC sub-call dispatch log (`"dispatch"`).
    Dispatch,
}

impl SpillLabel {
    /// Wire label string (`"result"` or `"dispatch"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Result => "result",
            Self::Dispatch => "dispatch",
        }
    }
}

/// Content block entering spill policy evaluation (`spill-policy/src/index.ts:38-40`).
#[derive(Clone, PartialEq, Eq)]
pub enum ContentBlock {
    /// Plain UTF-8 text block.
    Text(String),
    /// Normalized image attachment block.
    Image {
        /// Durable normalized image reference.
        attachment: ImageAttachmentRef,
    },
    /// Any other block kind (e.g. `reasoning`) that prevents retention rewriting.
    Unsupported {
        /// Opaque block kind tag.
        kind: String,
    },
}

impl fmt::Debug for ContentBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(text) => write!(f, "ContentBlock::Text(<{} bytes>)", text.len()),
            Self::Image { attachment } => f
                .debug_struct("ContentBlock::Image")
                .field("attachment", attachment)
                .finish(),
            Self::Unsupported { kind } => f
                .debug_struct("ContentBlock::Unsupported")
                .field("kind", kind)
                .finish(),
        }
    }
}

/// Token cost of one image occurrence returned by the active model route's image pricing
/// calculator (`spill-policy/src/index.ts:69-71`).
#[derive(Clone, PartialEq, Eq)]
pub struct ImageTokenPrice {
    /// Visual token count for the image itself.
    pub visual_tokens: u64,
    /// Accompanying descriptor text estimated alongside visual tokens.
    pub descriptor_text: String,
}

impl fmt::Debug for ImageTokenPrice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageTokenPrice")
            .field("visual_tokens", &self.visual_tokens)
            .field("descriptor_text_bytes", &self.descriptor_text.len())
            .finish()
    }
}

/// Outcome of evaluating spill policy on one tool result (`spill-policy/src/index.ts:90-128`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpillOutcome {
    /// Retention disabled, content contains unsupported blocks, or total cost fits `max_inline_tokens`.
    NotNeeded,
    /// Full result was persisted to `spill_ref` and replaced with bounded preview + notice.
    Spilled {
        /// Saved spill artifact handle.
        spill_ref: SpillRef,
        /// Bounded model-facing blocks with adjacent text merged.
        content: Vec<RetainableBlock>,
        /// Exact UTF-8 text bytes omitted from the inline preview.
        omitted_bytes: u64,
        /// Exact count of whole images omitted from the inline preview.
        omitted_images: u64,
    },
    /// Best-effort degradation: full inline content should remain visible and `reason` logged.
    KeptInlineFallback {
        /// Structured diagnostic explaining why spill did not replace inline content.
        reason: SpillError,
    },
}

/// Narrow ordered content to retainable text/image blocks (`spill-policy/src/index.ts:38-40`).
pub fn is_retainable(content: &[ContentBlock]) -> bool {
    content
        .iter()
        .all(|b| matches!(b, ContentBlock::Text(_) | ContentBlock::Image { .. }))
}

/// Format the execution-readable image recovery address written into the full spilled text
/// (`spill-policy/src/index.ts:86`).
pub fn format_image_recovery_marker(
    readonly_path: &str,
    attachment: &ImageAttachmentRef,
) -> String {
    format!(
        "\n[Image: {}; {}; {}x{}. Use read_image to view it.]\n",
        json_escape(readonly_path),
        attachment.media_type.as_str(),
        attachment.width,
        attachment.height,
    )
}

/// Render full ordered text with an execution-readable attachment path at each image position
/// (`spill-policy/src/index.ts:77-88`).
pub fn render_full_text<R>(
    content: &[RetainableBlock],
    resolve_readonly_path: R,
) -> Result<String, SpillError>
where
    R: Fn(&ImageAttachmentRef) -> Option<String>,
{
    let mut out = String::new();
    for block in content {
        match block {
            RetainableBlock::Text(text) => {
                let next_len = out.len().checked_add(text.len()).ok_or_else(|| {
                    SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Full spilled text length overflowed.",
                        format!("at most {MAX_SPILL_CONTENT_BYTES} bytes"),
                        "usize overflow",
                        "harness-spill::policy::render_full_text (spill-policy/src/index.ts:78)",
                        "reduce tool output size",
                    )
                })?;
                if next_len > MAX_SPILL_CONTENT_BYTES {
                    return Err(SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Full spilled text exceeds maximum byte cap.",
                        format!("at most {MAX_SPILL_CONTENT_BYTES} bytes"),
                        format!("{next_len} bytes"),
                        "harness-spill::policy::render_full_text (spill-policy/src/index.ts:78)",
                        "bound tool output below maximum spill size",
                    ));
                }
                out.push_str(text);
            }
            RetainableBlock::Image { attachment } => {
                let Some(path) = resolve_readonly_path(attachment) else {
                    return Err(SpillError::new(
                        SpillErrorCode::MissingImageAccess,
                        "Image attachment has no readable attachment path.",
                        "resolved readonly attachment path",
                        "missing attachment or filesystem path mapping",
                        "harness-spill::policy::render_full_text (spill-policy/src/index.ts:85)",
                        "mount attachment and filesystem services with readable host paths",
                    ));
                };
                let marker = format_image_recovery_marker(&path, attachment);
                let next_len = out.len().checked_add(marker.len()).ok_or_else(|| {
                    SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Full spilled text length overflowed.",
                        format!("at most {MAX_SPILL_CONTENT_BYTES} bytes"),
                        "usize overflow",
                        "harness-spill::policy::render_full_text (spill-policy/src/index.ts:86)",
                        "reduce tool output size",
                    )
                })?;
                if next_len > MAX_SPILL_CONTENT_BYTES {
                    return Err(SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Full spilled text exceeds maximum byte cap.",
                        format!("at most {MAX_SPILL_CONTENT_BYTES} bytes"),
                        format!("{next_len} bytes"),
                        "harness-spill::policy::render_full_text (spill-policy/src/index.ts:86)",
                        "bound tool output below maximum spill size",
                    ));
                }
                out.push_str(&marker);
            }
        }
    }
    Ok(out)
}

/// Merge adjacent text blocks so wire and preview framing pay one text block cost
/// (`spill-policy/src/index.ts:116-123`).
pub fn merge_adjacent_text_blocks(blocks: Vec<RetainableBlock>) -> Vec<RetainableBlock> {
    let mut merged: Vec<RetainableBlock> = Vec::with_capacity(blocks.len());
    for block in blocks {
        match block {
            RetainableBlock::Text(text) => {
                if let Some(RetainableBlock::Text(prev)) = merged.last_mut() {
                    prev.push_str(&text);
                } else {
                    merged.push(RetainableBlock::Text(text));
                }
            }
            img @ RetainableBlock::Image { .. } => merged.push(img),
        }
    }
    merged
}

/// Whether `tools/post-execute` should skip spilling this accepted decision
/// (`spill-policy/src/index.ts:132-136`).
///
/// Skips value-replacement decisions, `read` tool results (prevents `read -> spill -> read`
/// loops), and nested text-only PTC sub-calls (which spill via the dispatch-log arm).
pub fn should_skip_post_execute(
    tool_name: &str,
    has_value_override: bool,
    is_nested: bool,
    has_images: bool,
) -> bool {
    if has_value_override || tool_name == "read" {
        return true;
    }
    is_nested && !has_images
}

/// Whether a nested PTC tool call whose images were all omitted should attach the bounded
/// recovery preview as an additional user context (`spill-policy/src/index.ts:140`).
pub fn should_forward_ptc_omitted_image_context(
    is_nested: bool,
    is_error: bool,
    original_had_images: bool,
    retained: &[RetainableBlock],
) -> bool {
    is_nested
        && !is_error
        && original_had_images
        && !retained
            .iter()
            .any(|b| matches!(b, RetainableBlock::Image { .. }))
}

/// Pure spill-policy evaluation matching `bound(...)` in `spill-policy/src/index.ts:90-128`.
///
/// All host dependencies (spill backend, text token estimator, image pricing calculator, and
/// attachment path resolver) are injected by the caller.
#[allow(clippy::too_many_arguments)]
pub fn apply_spill_policy<S, E, P, R>(
    config: SpillPolicyConfig,
    exec: &SpillPolicyExec,
    tool_name: &str,
    call_id: &ToolCallId,
    label: SpillLabel,
    content: &[ContentBlock],
    store: Option<&mut S>,
    estimate_text_tokens: E,
    price_images: P,
    resolve_readonly_path: R,
) -> SpillOutcome
where
    S: SpillStore + ?Sized,
    E: Fn(&str) -> u64,
    P: Fn(&[&ImageAttachmentRef]) -> Option<Vec<ImageTokenPrice>>,
    R: Fn(&ImageAttachmentRef) -> Option<String>,
{
    let Some(max_tokens) = config.max_inline_tokens else {
        return SpillOutcome::NotNeeded;
    };

    if content.len() > MAX_BLOCKS_PER_RESULT {
        return SpillOutcome::KeptInlineFallback {
            reason: SpillError::new(
                SpillErrorCode::LimitExceeded,
                "Tool result exceeds maximum block count cap.",
                format!("at most {MAX_BLOCKS_PER_RESULT} blocks"),
                format!("{} blocks", content.len()),
                "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:90)",
                "reduce the number of content blocks returned by the tool",
            ),
        };
    }

    if !is_retainable(content) {
        return SpillOutcome::NotNeeded;
    }

    let retainable: Vec<RetainableBlock> = content
        .iter()
        .filter_map(|b| match b {
            ContentBlock::Text(t) => Some(RetainableBlock::Text(t.clone())),
            ContentBlock::Image { attachment } => Some(RetainableBlock::Image {
                attachment: attachment.clone(),
            }),
            ContentBlock::Unsupported { .. } => None,
        })
        .collect();

    let mut image_refs: Vec<&ImageAttachmentRef> = Vec::new();
    let mut block_image_slot: Vec<Option<usize>> = Vec::with_capacity(retainable.len());
    for block in &retainable {
        if let RetainableBlock::Image { attachment } = block {
            block_image_slot.push(Some(image_refs.len()));
            image_refs.push(attachment);
        } else {
            block_image_slot.push(None);
        }
    }

    let mut image_costs: Vec<u64> = Vec::with_capacity(image_refs.len());
    if !image_refs.is_empty() {
        let Some(prices) = price_images(&image_refs) else {
            return SpillOutcome::KeptInlineFallback {
                reason: SpillError::new(
                    SpillErrorCode::MissingImagePricing,
                    "the current model has no image token calculator",
                    "model route imageRequestPricing calculator",
                    "None",
                    "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:66)",
                    "configure an image token calculator on the active model route",
                ),
            };
        };
        if prices.len() != image_refs.len() {
            return SpillOutcome::KeptInlineFallback {
                reason: SpillError::new(
                    SpillErrorCode::InconsistentImagePricing,
                    "image token calculator returned an inconsistent occurrence count",
                    format!("{} image prices", image_refs.len()),
                    format!("{} image prices", prices.len()),
                    "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:68)",
                    "return exactly one ImageTokenPrice per input image occurrence",
                ),
            };
        }
        for price in &prices {
            let desc_tokens = estimate_text_tokens(&price.descriptor_text);
            let Some(cost) = price.visual_tokens.checked_add(desc_tokens) else {
                return SpillOutcome::KeptInlineFallback {
                    reason: SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Image token cost overflowed u64.",
                        "bounded image token estimate",
                        "u64 overflow",
                        "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:71)",
                        "return bounded visual token counts",
                    ),
                };
            };
            image_costs.push(cost);
        }
    }

    let price_at = |idx: usize, block: &RetainableBlock| -> u64 {
        match block {
            RetainableBlock::Text(text) => estimate_text_tokens(text),
            RetainableBlock::Image { .. } => block_image_slot
                .get(idx)
                .and_then(|slot| *slot)
                .and_then(|s| image_costs.get(s))
                .copied()
                .unwrap_or(0),
        }
    };

    let mut total_cost: u64 = 0;
    for (idx, block) in retainable.iter().enumerate() {
        let cost = price_at(idx, block);
        total_cost = match total_cost.checked_add(cost) {
            Some(v) => v,
            None => {
                return SpillOutcome::KeptInlineFallback {
                    reason: SpillError::new(
                        SpillErrorCode::LimitExceeded,
                        "Aggregate token cost overflowed u64.",
                        "bounded aggregate token cost",
                        "u64 overflow",
                        "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:97)",
                        "return bounded token estimates",
                    ),
                };
            }
        };
    }

    if total_cost <= max_tokens {
        return SpillOutcome::NotNeeded;
    }

    let Some(owner_session_id) = exec.session_id.clone() else {
        return SpillOutcome::KeptInlineFallback {
            reason: SpillError::new(
                SpillErrorCode::MissingSessionOwner,
                "no session owner for tool spill",
                "SpillPolicyExec.session_id = Some(SessionId)",
                "None",
                "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:99)",
                "attach owning session header id to tool execution",
            ),
        };
    };

    let Some(spill_store) = store else {
        return SpillOutcome::KeptInlineFallback {
            reason: SpillError::new(
                SpillErrorCode::StoreUnavailable,
                "no ctx.spillStore backend loaded",
                "mounted SpillStore implementation",
                "None",
                "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:101)",
                "mount a SpillStore backend before enabling spill-policy",
            ),
        };
    };

    let full_text = match render_full_text(&retainable, resolve_readonly_path) {
        Ok(text) => text,
        Err(reason) => return SpillOutcome::KeptInlineFallback { reason },
    };

    let save_request = SaveTextSpill {
        owner: SpillOwner {
            session_id: owner_session_id,
        },
        source: SpillSource::Tool {
            tool_name: tool_name.to_owned(),
            call_id: call_id.clone(),
            label: label.as_str().to_owned(),
        },
        suggested_name: format!("{tool_name}.txt"),
        content: full_text,
    };

    if let Err(reason) = save_request.validate() {
        return SpillOutcome::KeptInlineFallback { reason };
    }

    let spill_ref = match spill_store.save_text(&save_request) {
        Ok(r) => r,
        Err(reason) => return SpillOutcome::KeptInlineFallback { reason },
    };
    if let Err(reason) = spill_ref.validate() {
        return SpillOutcome::KeptInlineFallback { reason };
    }

    let mut total_bytes: u64 = 0;
    for block in &retainable {
        if let RetainableBlock::Text(text) = block {
            let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
            total_bytes = total_bytes.saturating_add(len);
        }
    }
    let total_images = u64::try_from(image_refs.len()).unwrap_or(u64::MAX);

    let worst_notice = format_spill_notice(
        Omitted::Exact(total_bytes),
        &spill_ref.locator,
        &spill_ref.retrieval_hint,
        total_images,
    );
    if estimate_text_tokens(&worst_notice) > max_tokens {
        return SpillOutcome::KeptInlineFallback {
            reason: SpillError::new(
                SpillErrorCode::NoticeExceedsBudget,
                "spill notice exceeds maxInlineTokens",
                format!("notice token cost <= {max_tokens}"),
                format!("{} tokens", estimate_text_tokens(&worst_notice)),
                "harness-spill::policy::apply_spill_policy (spill-policy/src/index.ts:110)",
                "increase maxInlineTokens above the spill notice footprint",
            ),
        };
    }

    let padded_worst = format!("\n\n{worst_notice}");
    let reserved = estimate_text_tokens(SPILL_GAP_TEXT)
        .saturating_add(estimate_text_tokens(&padded_worst));
    let content_budget = max_tokens.saturating_sub(reserved);

    let retained = retain_content_indexed(&retainable, content_budget, &price_at);
    let footer = format_spill_notice(
        Omitted::Exact(retained.omitted_bytes),
        &spill_ref.locator,
        &spill_ref.retrieval_hint,
        retained.omitted_images,
    );

    let assembled = if retained.head.is_empty() && retained.tail.is_empty() {
        vec![RetainableBlock::Text(footer)]
    } else {
        let mut blocks =
            Vec::with_capacity(retained.head.len() + retained.tail.len() + 2);
        blocks.extend(retained.head);
        blocks.push(RetainableBlock::Text(SPILL_GAP_TEXT.to_owned()));
        blocks.extend(retained.tail);
        blocks.push(RetainableBlock::Text(format!("\n\n{footer}")));
        blocks
    };

    let merged = merge_adjacent_text_blocks(assembled);
    SpillOutcome::Spilled {
        spill_ref,
        content: merged,
        omitted_bytes: retained.omitted_bytes,
        omitted_images: retained.omitted_images,
    }
}
