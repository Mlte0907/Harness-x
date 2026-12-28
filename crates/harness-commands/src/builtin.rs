//! First-party command identities and English/Chinese input spellings.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/commands/src/builtin.ts:1-49`
//!     (`BUILTINS`, `BuiltinCommandName`, `builtinCommandTokens`, `builtinCommandName`,
//!     `resolveCommand`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/commands/tests/builtin.spec.ts:1-39`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum `BuiltinCommandName`)

use std::fmt;

use crate::types::CommandDescriptor;

/// All six stable first-party command capabilities (`builtin.ts:4-11`).
pub const ALL_BUILTIN_COMMANDS: [BuiltinCommandName; 6] = [
    BuiltinCommandName::Goal,
    BuiltinCommandName::Plan,
    BuiltinCommandName::Feedback,
    BuiltinCommandName::Compact,
    BuiltinCommandName::Permission,
    BuiltinCommandName::Export,
];

/// Stable first-party capabilities, independent of their registered command names (`builtin.ts:14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BuiltinCommandName {
    /// `@deepseek-ai/dsh-command-goal` (`goal` / `目标`).
    Goal,
    /// `@deepseek-ai/dsh-plan-mode` (`plan` / `计划`).
    Plan,
    /// `@deepseek-ai/dsh-command-feedback` (`feedback` / `反馈`).
    Feedback,
    /// `@deepseek-ai/dsh-command-compact` (`compact` / `压缩`).
    Compact,
    /// `@deepseek-ai/dsh-permission-presets` (`permission` / `权限`).
    Permission,
    /// `@deepseek-ai/dsh-session-log-export` (`export` / `导出`).
    Export,
}

impl BuiltinCommandName {
    /// Stable plugin-owned `definitionId` string (`builtin.ts:4-11`).
    pub const fn definition_id(self) -> &'static str {
        match self {
            Self::Goal => "@deepseek-ai/dsh-command-goal",
            Self::Plan => "@deepseek-ai/dsh-plan-mode",
            Self::Feedback => "@deepseek-ai/dsh-command-feedback",
            Self::Compact => "@deepseek-ai/dsh-command-compact",
            Self::Permission => "@deepseek-ai/dsh-permission-presets",
            Self::Export => "@deepseek-ai/dsh-session-log-export",
        }
    }

    /// English spelling recognized by command input (`builtin.ts:18`).
    pub const fn en_token(self) -> &'static str {
        match self {
            Self::Goal => "goal",
            Self::Plan => "plan",
            Self::Feedback => "feedback",
            Self::Compact => "compact",
            Self::Permission => "permission",
            Self::Export => "export",
        }
    }

    /// Simplified Chinese spelling recognized by command input (`builtin.ts:19`).
    pub const fn zh_token(self) -> &'static str {
        match self {
            Self::Goal => "目标",
            Self::Plan => "计划",
            Self::Feedback => "反馈",
            Self::Compact => "压缩",
            Self::Permission => "权限",
            Self::Export => "导出",
        }
    }

    /// Look up a builtin capability by its stable `definitionId` (`builtin.ts:27-30`).
    pub fn from_definition_id(id: &str) -> Option<Self> {
        match id {
            "@deepseek-ai/dsh-command-goal" => Some(Self::Goal),
            "@deepseek-ai/dsh-plan-mode" => Some(Self::Plan),
            "@deepseek-ai/dsh-command-feedback" => Some(Self::Feedback),
            "@deepseek-ai/dsh-command-compact" => Some(Self::Compact),
            "@deepseek-ai/dsh-permission-presets" => Some(Self::Permission),
            "@deepseek-ai/dsh-session-log-export" => Some(Self::Export),
            _ => None,
        }
    }

    /// Look up a builtin capability from either its English or Simplified Chinese token
    /// (`builtin.ts:32-35`).
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "goal" | "目标" => Some(Self::Goal),
            "plan" | "计划" => Some(Self::Plan),
            "feedback" | "反馈" => Some(Self::Feedback),
            "compact" | "压缩" => Some(Self::Compact),
            "permission" | "权限" => Some(Self::Permission),
            "export" | "导出" => Some(Self::Export),
            _ => None,
        }
    }
}

impl fmt::Display for BuiltinCommandName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.en_token())
    }
}

/// Identify a first-party definition after scoped shadowing (`builtin.ts:27-30`).
pub fn builtin_command_name(descriptor: &CommandDescriptor) -> Option<BuiltinCommandName> {
    let id = descriptor.definition_id.as_ref()?.as_str();
    BuiltinCommandName::from_definition_id(id)
}

/// Resolve a typed spelling without overriding an exact scoped command name (`builtin.ts:43-49`).
///
/// Exact name matches in `descriptors` always take priority; aliases only select their
/// first-party `definitionId`.
pub fn resolve_command<'a>(
    token: &str,
    descriptors: &'a [CommandDescriptor],
) -> Option<&'a CommandDescriptor> {
    if let Some(exact) = descriptors.iter().find(|d| d.name == token) {
        return Some(exact);
    }
    let builtin = BuiltinCommandName::from_token(token)?;
    let target_id = builtin.definition_id();
    descriptors
        .iter()
        .find(|d| d.definition_id.as_ref().map(|id| id.as_str()) == Some(target_id))
}
