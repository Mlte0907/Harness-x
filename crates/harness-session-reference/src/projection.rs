//! Current-surface conversation projection and exact UTF-8 byte-bounded retention.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/projection.ts:1-178`
//!     (`projectSessionConversation`, `retainReferencedSession`, `truncateWithNotice`)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:183-336`
//!     (`TextRetainer` `headTail` UTF-8 boundary-safe prefix/suffix retention and exact omitted
//!     byte accounting)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 char-boundary preservation, checked
//!     arithmetic, DoS caps on event/block/byte counts, zero panics on all public APIs)

use crate::config::{
    MAX_ALLOWED_REFERENCE_BYTES, MAX_CONTENT_BLOCKS_PER_MESSAGE, MAX_LABEL_BYTES, MAX_PATH_BYTES,
    MAX_SESSION_ID_BYTES, MAX_SURFACE_EVENTS,
};
use crate::error::{SessionReferenceError, SessionReferenceErrorCode};
use crate::serialization::{
    conversation_item_tag_safe_bytes, serialize_referenced_session_data_tag_safe,
};
use crate::types::{
    ConversationRole, MessageContentBlock, ReferenceRetentionStats, ReferencedConversationItem,
    ReferencedSessionData, SessionSurfaceSnapshot, SurfaceEvent, UserMessageSourceKind,
};

/// Result of projecting and byte-bounding one referenced session snapshot (`projection.ts:76-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedReferencedSession {
    /// Preview data fitting within `max_bytes`.
    pub data: ReferencedSessionData,
    /// Full un-truncated projected data from the same snapshot.
    pub full_data: ReferencedSessionData,
    /// Retention accounting stored in durable source metadata.
    pub stats: ReferenceRetentionStats,
}

/// Result of UTF-8 boundary-safe `headTail` text retention (`output-retention/src/index.ts:51-55`).
#[derive(Clone, PartialEq, Eq)]
pub struct RetainedHeadTail {
    /// Retained UTF-8 text (never splits a code point or introduces U+FFFD).
    pub text: String,
    /// Exact UTF-8 bytes omitted from the source string.
    pub omitted_bytes: usize,
}

impl std::fmt::Debug for RetainedHeadTail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedHeadTail")
            .field("text_bytes", &self.text.len())
            .field("omitted_bytes", &self.omitted_bytes)
            .finish()
    }
}

struct ProjectedItem {
    role: ConversationRole,
    text: String,
    checkpoint: bool,
    original_text: String,
    omitted_bytes: usize,
    serialized_bytes: usize,
}

/// Extract visible text blocks joined by `"\n"`, matching `extractTextContent(content, { separator: '\n' })`
/// (`projection.ts:48,53`).
pub fn extract_text_content(blocks: &[MessageContentBlock]) -> String {
    let mut out = String::new();
    let mut first = true;
    for block in blocks {
        if let MessageContentBlock::Text(text) = block {
            if !first {
                out.push('\n');
            }
            out.push_str(text);
            first = false;
        }
    }
    out
}

/// Project user/assistant conversation while excluding tools, reasoning, system/developer messages,
/// and injected user context (`projection.ts:41-67`).
pub fn project_session_conversation(
    snapshot: &SessionSurfaceSnapshot,
) -> Result<Vec<ReferencedConversationItem>, SessionReferenceError> {
    let projected = project_internal(snapshot)?;
    Ok(projected
        .into_iter()
        .map(|item| ReferencedConversationItem {
            role: item.role,
            text: item.text,
        })
        .collect())
}

fn project_internal(
    snapshot: &SessionSurfaceSnapshot,
) -> Result<Vec<ProjectedItem>, SessionReferenceError> {
    let location =
        "harness-session-reference::projection::project_session_conversation (upstream: session-reference/src/projection.ts:41-67)";
    if snapshot.events.len() > MAX_SURFACE_EVENTS {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "surface snapshot event count exceeds MAX_SURFACE_EVENTS",
            format!("<= {MAX_SURFACE_EVENTS} events"),
            format!("{} events", snapshot.events.len()),
            location,
            "bound surface snapshots to MAX_SURFACE_EVENTS",
        ));
    }
    let mut conversation = Vec::new();
    for event in &snapshot.events {
        match event {
            SurfaceEvent::UserMessage { source, content } => {
                if content.len() > MAX_CONTENT_BLOCKS_PER_MESSAGE {
                    return Err(SessionReferenceError::new(
                        SessionReferenceErrorCode::SessionReferenceInvalidReference,
                        "message content block count exceeds MAX_CONTENT_BLOCKS_PER_MESSAGE",
                        format!("<= {MAX_CONTENT_BLOCKS_PER_MESSAGE} blocks"),
                        format!("{} blocks", content.len()),
                        location,
                        "bound content blocks per message",
                    ));
                }
                let checkpoint = *source == UserMessageSourceKind::CompactCheckpoint;
                if !checkpoint && *source != UserMessageSourceKind::User {
                    continue;
                }
                let text = extract_text_content(content);
                if !text.is_empty() {
                    let serialized_bytes =
                        conversation_item_tag_safe_bytes(ConversationRole::User.as_str(), &text);
                    conversation.push(ProjectedItem {
                        role: ConversationRole::User,
                        original_text: text.clone(),
                        text,
                        checkpoint,
                        omitted_bytes: 0,
                        serialized_bytes,
                    });
                }
            }
            SurfaceEvent::AssistantMessage { content } => {
                if content.len() > MAX_CONTENT_BLOCKS_PER_MESSAGE {
                    return Err(SessionReferenceError::new(
                        SessionReferenceErrorCode::SessionReferenceInvalidReference,
                        "message content block count exceeds MAX_CONTENT_BLOCKS_PER_MESSAGE",
                        format!("<= {MAX_CONTENT_BLOCKS_PER_MESSAGE} blocks"),
                        format!("{} blocks", content.len()),
                        location,
                        "bound content blocks per message",
                    ));
                }
                let text = extract_text_content(content);
                if !text.is_empty() {
                    let serialized_bytes = conversation_item_tag_safe_bytes(
                        ConversationRole::Assistant.as_str(),
                        &text,
                    );
                    conversation.push(ProjectedItem {
                        role: ConversationRole::Assistant,
                        original_text: text.clone(),
                        text,
                        checkpoint: false,
                        omitted_bytes: 0,
                        serialized_bytes,
                    });
                }
            }
            SurfaceEvent::DeveloperMessage
            | SurfaceEvent::SystemMessage
            | SurfaceEvent::ToolResult => {}
        }
    }
    Ok(conversation)
}

/// Fit one projected snapshot into an exact rendered tag-safe JSON-object UTF-8 byte cap
/// (`projection.ts:76-147`).
///
/// Returns `Ok(None)` when fixed metadata cannot fit inside `max_bytes`.
pub fn retain_referenced_session(
    snapshot: &SessionSurfaceSnapshot,
    label: &str,
    max_bytes: usize,
) -> Result<Option<RetainedReferencedSession>, SessionReferenceError> {
    let location =
        "harness-session-reference::projection::retain_referenced_session (upstream: session-reference/src/projection.ts:76-147)";
    if snapshot.session_id.len() > MAX_SESSION_ID_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "snapshot session id exceeds MAX_SESSION_ID_BYTES",
            format!("<= {MAX_SESSION_ID_BYTES} bytes"),
            format!("{} bytes", snapshot.session_id.len()),
            location,
            "keep session ids within MAX_SESSION_ID_BYTES",
        ));
    }
    if label.len() > MAX_LABEL_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidReference,
            "snapshot label exceeds MAX_LABEL_BYTES",
            format!("<= {MAX_LABEL_BYTES} bytes"),
            format!("{} bytes", label.len()),
            location,
            "keep labels within MAX_LABEL_BYTES",
        ));
    }
    if let Some(cwd) = &snapshot.cwd {
        if cwd.len() > MAX_PATH_BYTES {
            return Err(SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceInvalidReference,
                "snapshot cwd exceeds MAX_PATH_BYTES",
                format!("<= {MAX_PATH_BYTES} bytes"),
                format!("{} bytes", cwd.len()),
                location,
                "keep working directory paths within MAX_PATH_BYTES",
            ));
        }
    }
    if max_bytes == 0 || max_bytes > MAX_ALLOWED_REFERENCE_BYTES {
        return Err(SessionReferenceError::new(
            SessionReferenceErrorCode::SessionReferenceInvalidConfig,
            "max_bytes must be within 1..=MAX_ALLOWED_REFERENCE_BYTES",
            format!("1..={MAX_ALLOWED_REFERENCE_BYTES}"),
            format!("max_bytes={max_bytes}"),
            location,
            "provide a positive max_bytes within MAX_ALLOWED_REFERENCE_BYTES",
        ));
    }

    let original = project_internal(snapshot)?;
    let original_len = original.len();
    let compacted = original.iter().any(|item| item.checkpoint);
    let mut omitted_messages: usize = 0;
    let mut dropped_omitted_bytes: usize = 0;

    let build_data = |items: &[ProjectedItem]| ReferencedSessionData {
        session_id: snapshot.session_id.clone(),
        label: label.to_owned(),
        cwd: snapshot.cwd.clone(),
        captured_through_seq: snapshot.captured_through_seq,
        conversation: items
            .iter()
            .map(|item| ReferencedConversationItem {
                role: item.role,
                text: item.text.clone(),
            })
            .collect(),
    };

    let full_data = build_data(&original);
    let empty_envelope_bytes = serialize_referenced_session_data_tag_safe(&build_data(&[])).len();
    let mut current_size = empty_envelope_bytes;
    for (idx, item) in original.iter().enumerate() {
        let comma = usize::from(idx > 0);
        current_size = current_size
            .checked_add(comma)
            .and_then(|n| n.checked_add(item.serialized_bytes))
            .ok_or_else(|| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                    "serialized snapshot byte count overflow",
                    "serialized size <= usize::MAX",
                    "overflow",
                    location,
                    "reduce snapshot size",
                )
            })?;
    }

    // Phase 1 (O(N)): drop oldest non-checkpoint, non-newest whole messages until under budget.
    let newest_index = original_len.saturating_sub(1);
    let mut remaining_count = original_len;
    let mut retained: Vec<ProjectedItem> = Vec::with_capacity(original_len);
    for (idx, item) in original.into_iter().enumerate() {
        if current_size > max_bytes && !item.checkpoint && idx != newest_index {
            let comma = usize::from(remaining_count > 1);
            current_size = current_size.saturating_sub(item.serialized_bytes.saturating_add(comma));
            remaining_count = remaining_count.saturating_sub(1);
            omitted_messages = omitted_messages.checked_add(1).ok_or_else(|| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                    "omitted message counter overflow",
                    "omitted_messages <= usize::MAX",
                    "overflow",
                    location,
                    "reduce snapshot message count",
                )
            })?;
            dropped_omitted_bytes = dropped_omitted_bytes
                .checked_add(item.original_text.len())
                .ok_or_else(|| {
                    SessionReferenceError::new(
                        SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                        "omitted byte counter overflow",
                        "omitted_bytes <= usize::MAX",
                        "overflow",
                        location,
                        "reduce snapshot text size",
                    )
                })?;
        } else {
            retained.push(item);
        }
    }

    // Phase 2: iteratively shorten the longest remaining message until the serialized object fits.
    while current_size > max_bytes {
        let mut longest_index: Option<usize> = None;
        let mut longest_bytes: usize = 0;
        for (idx, item) in retained.iter().enumerate() {
            let bytes = item.text.len();
            if bytes > longest_bytes {
                longest_bytes = bytes;
                longest_index = Some(idx);
            }
        }
        let Some(idx) = longest_index else {
            return Ok(None);
        };
        if longest_bytes == 0 {
            return Ok(None);
        }
        let overflow = current_size.saturating_sub(max_bytes);
        let target = longest_bytes.saturating_sub(overflow);
        let shortened = truncate_with_notice(&retained[idx].original_text, target);
        if shortened.text == retained[idx].text {
            return Ok(None);
        }
        let new_serialized_bytes =
            conversation_item_tag_safe_bytes(retained[idx].role.as_str(), &shortened.text);
        current_size = current_size
            .saturating_sub(retained[idx].serialized_bytes)
            .checked_add(new_serialized_bytes)
            .ok_or_else(|| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                    "serialized snapshot byte count overflow",
                    "serialized size <= usize::MAX",
                    "overflow",
                    location,
                    "reduce snapshot size",
                )
            })?;
        retained[idx].text = shortened.text;
        retained[idx].omitted_bytes = shortened.omitted_bytes;
        retained[idx].serialized_bytes = new_serialized_bytes;
    }

    let mut retained_omitted_bytes: usize = 0;
    for item in &retained {
        retained_omitted_bytes = retained_omitted_bytes
            .checked_add(item.omitted_bytes)
            .ok_or_else(|| {
                SessionReferenceError::new(
                    SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                    "retained omitted byte sum overflow",
                    "omitted_bytes <= usize::MAX",
                    "overflow",
                    location,
                    "reduce snapshot text size",
                )
            })?;
    }
    let omitted_bytes = retained_omitted_bytes
        .checked_add(dropped_omitted_bytes)
        .ok_or_else(|| {
            SessionReferenceError::new(
                SessionReferenceErrorCode::SessionReferenceBudgetExceeded,
                "total omitted byte sum overflow",
                "omitted_bytes <= usize::MAX",
                "overflow",
                location,
                "reduce snapshot text size",
            )
        })?;

    let retained_len = retained.len();
    let data = build_data(&retained);
    debug_assert_eq!(
        current_size,
        serialize_referenced_session_data_tag_safe(&data).len()
    );
    Ok(Some(RetainedReferencedSession {
        data,
        full_data,
        stats: ReferenceRetentionStats {
            compacted,
            original_messages: original_len,
            retained_messages: retained_len,
            omitted_messages,
            omitted_bytes,
            truncated: omitted_messages > 0 || omitted_bytes > 0,
        },
    }))
}

/// Head+tail UTF-8 byte-bounded retention for a complete string
/// (`output-retention/src/index.ts:276-336`).
///
/// When `head_bytes + tail_bytes >= text.len()`, returns `text` intact with `omitted_bytes = 0`.
/// Otherwise trims the prefix cut down to a UTF-8 boundary and the suffix cut up to a UTF-8
/// boundary so no code point is split, and reports the exact omitted byte count.
pub fn retain_head_tail_utf8(text: &str, head_bytes: usize, tail_bytes: usize) -> RetainedHeadTail {
    let total = text.len();
    let prefix_len = total.min(head_bytes);
    let suffix_len = (total - prefix_len).min(tail_bytes);
    let budget_omitted = total - prefix_len - suffix_len;

    if budget_omitted == 0 {
        return RetainedHeadTail {
            text: text.to_owned(),
            omitted_bytes: 0,
        };
    }

    let kept_prefix_end = floor_char_boundary(text, prefix_len);
    let suffix_start_raw = total - suffix_len;
    let kept_suffix_start = ceil_char_boundary(text, suffix_start_raw);

    let kept_prefix = &text[..kept_prefix_end];
    let kept_suffix = &text[kept_suffix_start..];
    let mut combined = String::with_capacity(kept_prefix.len() + kept_suffix.len());
    combined.push_str(kept_prefix);
    combined.push_str(kept_suffix);

    let omitted_bytes = total - kept_prefix.len() - kept_suffix.len();
    RetainedHeadTail {
        text: combined,
        omitted_bytes,
    }
}

/// Binary-search the largest head+tail prefix/suffix plus `\n[… omitted N UTF-8 bytes …]` marker
/// that fits within `max_output_bytes` (`projection.ts:149-178`).
pub fn truncate_with_notice(text: &str, max_output_bytes: usize) -> RetainedHeadTail {
    if text.len() <= max_output_bytes {
        return RetainedHeadTail {
            text: text.to_owned(),
            omitted_bytes: 0,
        };
    }

    let mut low: usize = 0;
    let mut high: usize = max_output_bytes;
    let mut best = RetainedHeadTail {
        text: String::new(),
        omitted_bytes: text.len(),
    };

    while low <= high {
        let retained_bytes = low + (high - low) / 2;
        let head_bytes = retained_bytes.div_ceil(2);
        let tail_bytes = retained_bytes / 2;
        let kept = retain_head_tail_utf8(text, head_bytes, tail_bytes);
        let candidate = format!("{}\n[… omitted {} UTF-8 bytes …]", kept.text, kept.omitted_bytes);
        if candidate.len() <= max_output_bytes {
            best = RetainedHeadTail {
                text: candidate,
                omitted_bytes: kept.omitted_bytes,
            };
            match retained_bytes.checked_add(1) {
                Some(next) => low = next,
                None => break,
            }
        } else if retained_bytes == 0 {
            break;
        } else {
            high = retained_bytes - 1;
        }
    }

    best
}

fn floor_char_boundary(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, index: usize) -> usize {
    let mut i = index.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}
