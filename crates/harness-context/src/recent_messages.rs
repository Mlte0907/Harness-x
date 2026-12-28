//! Recent dialogue and tool steps recorded as text inside a compaction checkpoint.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/recent-messages.ts:1-160`
//!     (`DIALOGUE_SOURCE_KINDS`, `contentText`, `cutMiddle`, `messageEntries`, `recentMessages`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure function;
//!     token pricer callback injected by caller, zero I/O)
//!   - `upstream/blood-guide/traps.txt:23` (UTF-8 safe Unicode code-point slicing via `chars()`,
//!     never slicing byte indices inside a multibyte character)
//! - **Own design (`own-design`) & Known Differences**:
//!   - `RecentMessageItem` pairs `harness_llm::Message` with `MessageSource` because
//!     `harness_llm::Message` does not yet store a `source` field.
//!   - `harness_llm::ContentBlock` currently covers `Text | Reasoning | ToolUse | ToolResult`
//!     (image/file blocks deferred), so `fileText` callback from `recent-messages.ts:23` is
//!     omitted and `ContentBlock::ToolResult { content, .. }` is read alongside `ContentBlock::Text`
//!     when rendering tool-result messages constructed via `Message::tool_result(...)`.

use std::collections::HashMap;

use harness_llm::{ContentBlock, Message, Role};
use harness_types::ToolCallId;

use crate::seam::{MessageSource, ToolResultLimits};

/// User-role `MessageSource` kinds carrying a person's or external task's dialogue input.
///
/// Mirrors `DIALOGUE_SOURCE_KINDS`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/recent-messages.ts:11-20`).
pub const DIALOGUE_SOURCE_KINDS: &[&str] = &[
    "user",
    "user-question-reply",
    "im",
    "agent-message",
    "team-message",
    "goal",
    "schedule",
    "webhook",
];

/// Return whether a user-role `MessageSource` kind counts as quotable dialogue.
pub fn is_dialogue_source_kind(kind: &str) -> bool {
    DIALOGUE_SOURCE_KINDS.contains(&kind)
}

/// One conversation message paired with its [`MessageSource`] for [`recent_messages`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecentMessageItem {
    pub message: Message,
    pub source: MessageSource,
}

impl RecentMessageItem {
    /// Pair a [`Message`] with its [`MessageSource`].
    pub fn new(message: Message, source: MessageSource) -> Self {
        Self { message, source }
    }
}

/// Replace the middle of `text` with a count of omitted Unicode code points when it exceeds
/// `limits.threshold_chars`.
///
/// Mirrors `cutMiddle`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/recent-messages.ts:56-63`).
/// Slices strictly on Unicode scalar values (`char`), never splitting a multibyte UTF-8 sequence.
pub fn cut_middle(text: &str, limits: ToolResultLimits) -> String {
    // Fast path: UTF-8 byte length is always >= Unicode code-point count.
    if text.len() <= limits.threshold_chars {
        return text.to_owned();
    }
    let points: Vec<char> = text.chars().collect();
    if points.len() <= limits.threshold_chars {
        return text.to_owned();
    }
    let head_len = limits.head_chars.min(points.len());
    let tail_start = points.len().saturating_sub(limits.tail_chars);
    let head: String = points[..head_len].iter().collect();
    let tail: String = points[tail_start..].iter().collect();
    let omitted = points
        .len()
        .saturating_sub(limits.head_chars)
        .saturating_sub(limits.tail_chars);
    format!("{head}\n[... {omitted} characters omitted ...]\n{tail}")
}

fn dialogue_content_text(content: &[ContentBlock]) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for block in content {
        match block {
            ContentBlock::Text { text } => parts.push(text.as_str()),
            ContentBlock::ToolResult { content, .. } => parts.push(content.as_str()),
            ContentBlock::Reasoning { .. } | ContentBlock::ToolUse { .. } => {}
        }
    }
    parts.join("\n").trim().to_owned()
}

fn tool_call_id_of(message: &Message) -> Option<&ToolCallId> {
    if let Some(id) = message.tool_call_id.as_ref() {
        return Some(id);
    }
    message.content.iter().find_map(|block| match block {
        ContentBlock::ToolResult { tool_call_id, .. } => Some(tool_call_id),
        _ => None,
    })
}

fn tool_result_is_error(message: &Message, call_id: &ToolCallId) -> bool {
    if message.is_error {
        return true;
    }
    message.content.iter().any(|block| {
        matches!(
            block,
            ContentBlock::ToolResult {
                tool_call_id,
                is_error: true,
                ..
            } if tool_call_id == call_id
        )
    })
}

fn message_entries(
    item: &RecentMessageItem,
    limits: ToolResultLimits,
    results: &HashMap<&ToolCallId, &Message>,
    failed_tool_calls: bool,
) -> Vec<String> {
    match item.message.role {
        Role::User => {
            if !is_dialogue_source_kind(item.source.kind()) {
                return Vec::new();
            }
            let text = dialogue_content_text(&item.message.content);
            if text.is_empty() {
                Vec::new()
            } else {
                vec![format!("[User] {text}")]
            }
        }
        Role::Assistant => {
            let mut entries = Vec::new();
            let text_parts: Vec<&str> = item
                .message
                .content
                .iter()
                .filter_map(|block| match block {
                    ContentBlock::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect();
            let text = text_parts.join("\n").trim().to_owned();
            if !text.is_empty() {
                entries.push(format!("[Assistant] {text}"));
            }
            for block in &item.message.content {
                let ContentBlock::ToolUse {
                    id,
                    name,
                    arguments,
                } = block
                else {
                    continue;
                };
                let result = results.get(id).copied();
                let failed = result.is_some_and(|r| tool_result_is_error(r, id));
                if failed && !failed_tool_calls {
                    continue;
                }
                entries.push(format!(
                    "[Tool call] {name}({})",
                    cut_middle(arguments, limits)
                ));
                if let Some(res) = result {
                    let label = if failed {
                        "[Tool error]"
                    } else {
                        "[Tool result]"
                    };
                    let body = cut_middle(&dialogue_content_text(&res.content), limits);
                    entries.push(format!("{label} {body}").trim_end().to_owned());
                }
            }
            entries
        }
        Role::System | Role::Developer | Role::Tool => Vec::new(),
    }
}

/// Record the newest dialogue and tool steps of a compacted span as text: whole messages from
/// newest backwards until the next message would exceed `budget_tokens`.
///
/// Mirrors `recentMessages`
/// (`upstream/dsh/packages/compaction/compaction-basic/src/recent-messages.ts:127-160`):
/// - An assistant message and all results of its tool calls are taken or left together as one unit.
/// - A tool call whose result has `is_error == true` is omitted unless `failed_tool_calls == true`,
///   in which case the result is labeled `[Tool error]`.
/// - Long tool arguments and tool results are shortened via [`cut_middle`].
/// - Exact budget equality (`used_tokens == budget_tokens`) is retained; exceeding `budget_tokens`
///   stops scanning immediately.
/// - Returns `None` when no dialogue message fits within `budget_tokens`.
pub fn recent_messages<F>(
    messages: &[RecentMessageItem],
    budget_tokens: u64,
    mut price: F,
    limits: ToolResultLimits,
    failed_tool_calls: bool,
) -> Option<String>
where
    F: FnMut(&Message) -> u64,
{
    let mut kept: Vec<String> = Vec::new();
    let mut results: HashMap<&ToolCallId, &Message> = HashMap::new();
    let mut used_tokens: u64 = 0;

    for item in messages.iter().rev() {
        if item.message.role == Role::Tool {
            if let Some(call_id) = tool_call_id_of(&item.message) {
                results.insert(call_id, &item.message);
            }
            continue;
        }
        let entries = message_entries(item, limits, &results, failed_tool_calls);
        // A provider may reuse the same call id in an earlier step (`recent-messages.ts:148-149`).
        if item.message.role == Role::Assistant {
            results.clear();
        }
        if entries.is_empty() {
            continue;
        }
        let recorded = entries.join("\n");
        let mut priced_msg = item.message.clone();
        priced_msg.content = vec![ContentBlock::text(recorded.clone())];
        used_tokens = used_tokens.saturating_add(price(&priced_msg));
        if used_tokens > budget_tokens {
            break;
        }
        kept.push(recorded);
    }

    if kept.is_empty() {
        return None;
    }
    kept.reverse();
    Some(kept.join("\n\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seam::{compact_checkpoint_source, CompactionId};
    use harness_types::MessageId;

    fn mid(s: &str) -> MessageId {
        MessageId::new(s).unwrap()
    }

    fn cid(s: &str) -> ToolCallId {
        ToolCallId::new(s).unwrap()
    }

    fn default_limits() -> ToolResultLimits {
        ToolResultLimits {
            threshold_chars: 64,
            head_chars: 10,
            tail_chars: 8,
        }
    }

    fn char_price(msg: &Message) -> u64 {
        msg.extract_text().chars().count() as u64
    }

    #[test]
    fn recent_messages_empty_and_zero_budget_return_none() {
        assert_eq!(
            recent_messages(&[], 100, char_price, default_limits(), false),
            None
        );
        let items = vec![RecentMessageItem::new(
            Message::user(mid("m1"), "hello"),
            MessageSource::user(),
        )];
        assert_eq!(
            recent_messages(&items, 0, char_price, default_limits(), false),
            None
        );
    }

    #[test]
    fn recent_messages_exact_budget_all_retained_and_over_budget() {
        let items = vec![
            RecentMessageItem::new(Message::user(mid("m1"), "first"), MessageSource::user()),
            RecentMessageItem::new(
                Message::assistant(mid("m2"), vec![ContentBlock::text("second")], "p", "m"),
                MessageSource::model(),
            ),
        ];
        // "[User] first" = 12 chars, "[Assistant] second" = 18 chars; sum = 30.
        let exact_second =
            recent_messages(&items, 18, char_price, default_limits(), false).unwrap();
        assert_eq!(exact_second, "[Assistant] second");

        // 17 is 1 below the newest message -> None.
        assert_eq!(
            recent_messages(&items, 17, char_price, default_limits(), false),
            None
        );

        // 30 fits both exactly.
        let both = recent_messages(&items, 30, char_price, default_limits(), false).unwrap();
        assert_eq!(both, "[User] first\n\n[Assistant] second");

        // 29 drops the older message.
        let one = recent_messages(&items, 29, char_price, default_limits(), false).unwrap();
        assert_eq!(one, "[Assistant] second");
    }

    #[test]
    fn recent_messages_keeps_or_drops_assistant_and_tool_results_atomically() {
        let call = cid("call-1");
        let items = vec![
            RecentMessageItem::new(
                Message::user(mid("m1"), "check file"),
                MessageSource::user(),
            ),
            RecentMessageItem::new(
                Message::assistant(
                    mid("m2"),
                    vec![
                        ContentBlock::text("reading"),
                        ContentBlock::tool_use(call.clone(), "read", r#"{"p":"a"}"#),
                    ],
                    "p",
                    "m",
                ),
                MessageSource::model(),
            ),
            RecentMessageItem::new(
                Message::tool_result(mid("m3"), call, "ok-data", false),
                MessageSource::tool(),
            ),
        ];

        let expected_pair =
            "[Assistant] reading\n[Tool call] read({\"p\":\"a\"})\n[Tool result] ok-data";
        let pair_cost = expected_pair.chars().count() as u64;

        // Exact cost keeps assistant + call + result together.
        let kept = recent_messages(&items, pair_cost, char_price, default_limits(), false).unwrap();
        assert_eq!(kept, expected_pair);

        // 1 token below drops the whole assistant+tool-result unit (never splits result from call).
        assert_eq!(
            recent_messages(&items, pair_cost - 1, char_price, default_limits(), false),
            None
        );
    }

    #[test]
    fn recent_messages_handles_failed_tool_calls_checkpoints_and_unicode_cutting() {
        let ok_call = cid("c-ok");
        let err_call = cid("c-err");
        let cp_source = MessageSource::from(compact_checkpoint_source(
            CompactionId::new("cmp-1").unwrap(),
            None,
        ));
        let long_unicode = "你好世界测试文本".repeat(12); // 96 chars > 64

        let items = vec![
            RecentMessageItem::new(Message::user(mid("cp"), "old checkpoint"), cp_source),
            RecentMessageItem::new(
                Message::assistant(
                    mid("a1"),
                    vec![
                        ContentBlock::tool_use(ok_call.clone(), "ok_tool", "{}"),
                        ContentBlock::tool_use(err_call.clone(), "bad_tool", "{}"),
                    ],
                    "p",
                    "m",
                ),
                MessageSource::model(),
            ),
            RecentMessageItem::new(
                Message::tool_result(mid("t1"), ok_call, long_unicode, false),
                MessageSource::tool(),
            ),
            RecentMessageItem::new(
                Message::tool_result(mid("t2"), err_call, "permission denied", true),
                MessageSource::tool(),
            ),
        ];

        // Checkpoint user message is skipped (not in DIALOGUE_SOURCE_KINDS); failed call omitted when false.
        let without_failed =
            recent_messages(&items, 10_000, char_price, default_limits(), false).unwrap();
        assert!(!without_failed.contains("old checkpoint"));
        assert!(!without_failed.contains("bad_tool"));
        assert!(!without_failed.contains("[Tool error]"));
        assert!(without_failed.contains("[... 78 characters omitted ...]"));

        // With failed_tool_calls = true, failed call & [Tool error] are recorded.
        let with_failed =
            recent_messages(&items, 10_000, char_price, default_limits(), true).unwrap();
        assert!(with_failed.contains("[Tool call] bad_tool({})"));
        assert!(with_failed.contains("[Tool error] permission denied"));
    }

    #[test]
    fn recent_messages_clears_reused_call_ids_across_steps_and_respects_unicode_threshold() {
        // Multibyte text whose byte len (60) > threshold (20) but code points (20) <= threshold (20).
        let cjk = "测".repeat(20);
        assert_eq!(cjk.len(), 60);
        assert_eq!(
            cut_middle(
                &cjk,
                ToolResultLimits {
                    threshold_chars: 20,
                    head_chars: 4,
                    tail_chars: 4,
                }
            ),
            cjk
        );

        // Reused ToolCallId in an earlier step without a result must NOT inherit the later step's result.
        let shared = cid("dup-call");
        let items = vec![
            RecentMessageItem::new(
                Message::assistant(
                    mid("a1"),
                    vec![ContentBlock::tool_use(shared.clone(), "old_tool", "{}")],
                    "p",
                    "m",
                ),
                MessageSource::model(),
            ),
            RecentMessageItem::new(
                Message::assistant(
                    mid("a2"),
                    vec![ContentBlock::tool_use(shared.clone(), "new_tool", "{}")],
                    "p",
                    "m",
                ),
                MessageSource::model(),
            ),
            RecentMessageItem::new(
                Message::tool_result(mid("t2"), shared, "new-output", false),
                MessageSource::tool(),
            ),
        ];
        let rendered = recent_messages(&items, 10_000, char_price, default_limits(), false).unwrap();
        assert_eq!(
            rendered,
            "[Tool call] old_tool({})\n\n[Tool call] new_tool({})\n[Tool result] new-output"
        );
    }

    #[test]
    fn advisory_a4_content_block_tool_result_is_error_marks_call_failed() {
        let call = cid("block-err-call");
        // Construct a Role::Tool message where top-level `message.is_error` is false,
        // while the embedded `ContentBlock::ToolResult` carries `is_error: true`.
        let block_err_msg = Message {
            id: mid("t-block-err"),
            role: Role::Tool,
            content: vec![ContentBlock::tool_result(
                call.clone(),
                "inner block failure",
                true,
            )],
            tool_call_id: Some(call.clone()),
            is_error: false,
            provider: None,
            model: None,
        };
        let items = vec![
            RecentMessageItem::new(
                Message::assistant(
                    mid("a-block"),
                    vec![ContentBlock::tool_use(call, "probe", "{}")],
                    "p",
                    "m",
                ),
                MessageSource::model(),
            ),
            RecentMessageItem::new(block_err_msg, MessageSource::tool()),
        ];

        // When failed_tool_calls = false, the call must be omitted as failed.
        assert_eq!(
            recent_messages(&items, 10_000, char_price, default_limits(), false),
            None
        );

        // When failed_tool_calls = true, it must be included and labeled `[Tool error]`.
        let rendered = recent_messages(&items, 10_000, char_price, default_limits(), true).unwrap();
        assert_eq!(
            rendered,
            "[Tool call] probe({})\n[Tool error] inner block failure"
        );
    }
}
