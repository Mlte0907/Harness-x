//! Provider-neutral conversation messages, roles, and content-block subset.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/types.ts:69-139` (`TextBlock`, `ReasoningBlock`,
//!     `ToolCallBlock`, `ContentBlock`)
//!   - `upstream/dsh/packages/llm/llm/src/message.ts:175-216,343-348` (`MessageRoleMap`,
//!     `SystemMessage`, `DeveloperMessage`, `UserMessage`, `AssistantMessage`, `ToolResultMessage`,
//!     `extractTextContent`)
//!   - `upstream/dsh/packages/llm/llm/src/content.ts` (image/file/tool-update projections deferred;
//!     recorded in `known_differences`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated enums for role & content blocks)
//! - **Own design (`own-design`)**:
//!   - `ContentBlock` implements the M1-003 subset (`Text`, `Reasoning`, `ToolUse`, `ToolResult`),
//!     leaving `Image`, `File`, `ToolAddition`, and `ToolRemoval` deferred to future batches.

use std::fmt;

use harness_types::{MessageId, ToolCallId};

/// Closed conversation message role vocabulary matching DSH `MessageRoleMap`
/// (`upstream/dsh/packages/llm/llm/src/message.ts:210-216`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    System,
    Developer,
    User,
    Assistant,
    Tool,
}

impl Role {
    /// Lowercase canonical wire role label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Developer => "developer",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::Tool => "tool",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Provider-neutral content block subset (`text`, `reasoning`, `tool_use`, `tool_result`).
///
/// Mirrors `TextBlock` / `ReasoningBlock` / `ToolCallBlock` (`types.ts:69-113`), plus
/// `ToolResult` for inline tool-result block representation (`own-design` per M1-003).
/// Image, file, tool-addition, and tool-removal blocks are deferred (see `known_differences`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentBlock {
    /// Visible text block (`types.ts:69-72`).
    Text { text: String },
    /// Reasoning / thinking content distinct from visible text (`types.ts:75-78`).
    Reasoning { text: String },
    /// Model-requested tool invocation (DSH `ToolCallBlock`, `types.ts:107-113`).
    ToolUse {
        /// Provider-issued call identifier correlating with the matching tool result.
        id: ToolCallId,
        /// Registered tool name.
        name: String,
        /// Raw JSON argument string produced by the model.
        arguments: String,
    },
    /// Tool execution outcome fed back to the model (`own-design` / DSH `ToolResultMessage`).
    ToolResult {
        /// Identifier of the `ToolUse` call this result answers.
        tool_call_id: ToolCallId,
        /// Model-facing textual result or error envelope.
        content: String,
        /// Whether the tool invocation failed or was intercepted by policy/capability gate.
        is_error: bool,
    },
}

impl ContentBlock {
    /// Construct a [`ContentBlock::Text`].
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    /// Construct a [`ContentBlock::Reasoning`].
    pub fn reasoning(text: impl Into<String>) -> Self {
        Self::Reasoning { text: text.into() }
    }

    /// Construct a [`ContentBlock::ToolUse`].
    pub fn tool_use(
        id: ToolCallId,
        name: impl Into<String>,
        arguments: impl Into<String>,
    ) -> Self {
        Self::ToolUse {
            id,
            name: name.into(),
            arguments: arguments.into(),
        }
    }

    /// Construct a [`ContentBlock::ToolResult`].
    pub fn tool_result(
        tool_call_id: ToolCallId,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        Self::ToolResult {
            tool_call_id,
            content: content.into(),
            is_error,
        }
    }

    /// Borrow text when this block is [`ContentBlock::Text`].
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text { text } => Some(text.as_str()),
            _ => None,
        }
    }

    /// Returns `true` when this block is [`ContentBlock::ToolUse`].
    pub const fn is_tool_use(&self) -> bool {
        matches!(self, Self::ToolUse { .. })
    }
}

/// Extract and join only `ContentBlock::Text` blocks in order, matching DSH `extractTextContent`
/// (`upstream/dsh/packages/llm/llm/src/message.ts:343-348`).
pub fn extract_text_content(blocks: &[ContentBlock], separator: &str, trim: bool) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for block in blocks {
        if let ContentBlock::Text { text } = block {
            if trim {
                let t = text.trim();
                if !t.is_empty() {
                    parts.push(t);
                }
            } else {
                parts.push(text.as_str());
            }
        }
    }
    parts.join(separator)
}

/// Provider-neutral conversation message aligned with DSH `Message`
/// (`upstream/dsh/packages/llm/llm/src/message.ts:163-219`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Stable message identity preserved across log and request boundaries.
    pub id: MessageId,
    /// Conversation role.
    pub role: Role,
    /// Ordered model-facing content blocks.
    pub content: Vec<ContentBlock>,
    /// Correlating `ToolCallId` when `role == Role::Tool`.
    pub tool_call_id: Option<ToolCallId>,
    /// Whether this tool-result message represents a failure/interception.
    pub is_error: bool,
    /// Provider attribution when `role == Role::Assistant`.
    pub provider: Option<String>,
    /// Model attribution when `role == Role::Assistant`.
    pub model: Option<String>,
}

impl Message {
    /// Construct a `system` message (`message.ts:311-317`). Empty `text` produces empty `content`.
    pub fn system(id: MessageId, text: impl Into<String>) -> Self {
        let text = text.into();
        let content = if text.is_empty() {
            Vec::new()
        } else {
            vec![ContentBlock::text(text)]
        };
        Self {
            id,
            role: Role::System,
            content,
            tool_call_id: None,
            is_error: false,
            provider: None,
            model: None,
        }
    }

    /// Construct a `developer` message (`message.ts:261-265`).
    pub fn developer(id: MessageId, content: Vec<ContentBlock>) -> Self {
        Self {
            id,
            role: Role::Developer,
            content,
            tool_call_id: None,
            is_error: false,
            provider: None,
            model: None,
        }
    }

    /// Construct a plain-text `user` message (`message.ts:272-279`).
    pub fn user(id: MessageId, text: impl Into<String>) -> Self {
        Self::user_blocks(id, vec![ContentBlock::text(text)])
    }

    /// Construct a `user` message with explicit content blocks.
    pub fn user_blocks(id: MessageId, content: Vec<ContentBlock>) -> Self {
        Self {
            id,
            role: Role::User,
            content,
            tool_call_id: None,
            is_error: false,
            provider: None,
            model: None,
        }
    }

    /// Construct a model-attributed `assistant` message (`message.ts:287-302`).
    pub fn assistant(
        id: MessageId,
        content: Vec<ContentBlock>,
        provider: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            id,
            role: Role::Assistant,
            content,
            tool_call_id: None,
            is_error: false,
            provider: Some(provider.into()),
            model: Some(model.into()),
        }
    }

    /// Construct a `tool` message answering one `ToolCallId` (`message.ts:326-334`).
    pub fn tool_result(
        id: MessageId,
        call_id: ToolCallId,
        content: impl Into<String>,
        is_error: bool,
    ) -> Self {
        let content_str = content.into();
        Self {
            id,
            role: Role::Tool,
            content: vec![ContentBlock::tool_result(
                call_id.clone(),
                content_str,
                is_error,
            )],
            tool_call_id: Some(call_id),
            is_error,
            provider: None,
            model: None,
        }
    }

    /// Join all visible `ContentBlock::Text` blocks in order.
    pub fn extract_text(&self) -> String {
        extract_text_content(&self.content, "", false)
    }

    /// Borrow all `ContentBlock::ToolUse` tuples `(id, name, arguments)` in order.
    pub fn tool_uses(&self) -> Vec<(&ToolCallId, &str, &str)> {
        self.content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolUse {
                    id,
                    name,
                    arguments,
                } => Some((id, name.as_str(), arguments.as_str())),
                _ => None,
            })
            .collect()
    }
}

/// Specialized model-produced assistant message aligned with DSH `AssistantMessage`
/// (`upstream/dsh/packages/llm/llm/src/message.ts:190-193`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantMessage {
    /// Stable message identity.
    pub id: MessageId,
    /// Ordered assembled blocks.
    pub content: Vec<ContentBlock>,
    /// Provider route that produced this message.
    pub provider: String,
    /// Model id that produced this message.
    pub model: String,
}

impl AssistantMessage {
    /// Construct a new [`AssistantMessage`].
    pub fn new(
        id: MessageId,
        content: Vec<ContentBlock>,
        provider: impl Into<String>,
        model: impl Into<String>,
    ) -> Self {
        Self {
            id,
            content,
            provider: provider.into(),
            model: model.into(),
        }
    }

    /// Extract visible text blocks joined without separator.
    pub fn text(&self) -> String {
        extract_text_content(&self.content, "", false)
    }

    /// Borrow all `ContentBlock::ToolUse` calls in order.
    pub fn tool_uses(&self) -> Vec<(&ToolCallId, &str, &str)> {
        self.content
            .iter()
            .filter_map(|block| match block {
                ContentBlock::ToolUse {
                    id,
                    name,
                    arguments,
                } => Some((id, name.as_str(), arguments.as_str())),
                _ => None,
            })
            .collect()
    }

    /// Clone into a generic conversation [`Message`].
    pub fn to_message(&self) -> Message {
        Message::assistant(
            self.id.clone(),
            self.content.clone(),
            self.provider.clone(),
            self.model.clone(),
        )
    }

    /// Convert into a generic conversation [`Message`].
    pub fn into_message(self) -> Message {
        Message::assistant(self.id, self.content, self.provider, self.model)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_constructors_and_extract_text_preserve_semantics() {
        let m_sys = Message::system(MessageId::new("m0").unwrap(), "");
        assert!(m_sys.content.is_empty());

        let m_user = Message::user_blocks(
            MessageId::new("m1").unwrap(),
            vec![
                ContentBlock::text("  hello  "),
                ContentBlock::reasoning("hidden"),
                ContentBlock::text("   "),
                ContentBlock::text("world"),
            ],
        );
        assert_eq!(m_user.extract_text(), "  hello     world");
        assert_eq!(
            extract_text_content(&m_user.content, " ", true),
            "hello world"
        );

        let call_id = ToolCallId::new("call-1").unwrap();
        let m_asst = AssistantMessage::new(
            MessageId::new("m2").unwrap(),
            vec![
                ContentBlock::text("checking"),
                ContentBlock::tool_use(call_id.clone(), "read_file", r#"{"path":"a.txt"}"#),
            ],
            "deepseek",
            "deepseek-chat",
        );
        assert_eq!(m_asst.text(), "checking");
        assert_eq!(m_asst.tool_uses().len(), 1);
        assert_eq!(m_asst.tool_uses()[0].1, "read_file");

        let m_tool = Message::tool_result(
            MessageId::new("m3").unwrap(),
            call_id.clone(),
            "file body",
            false,
        );
        assert_eq!(m_tool.role, Role::Tool);
        assert_eq!(m_tool.tool_call_id, Some(call_id));
        assert!(!m_tool.is_error);
    }
}
