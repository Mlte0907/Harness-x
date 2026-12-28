//! Input normalization shared by Agent Teams commands.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/team/agent-team/src/validation.ts:1-34` (`requiredText`, `writeScope`)
//!   - `upstream/dsh/packages/team/agent-team/src/task-board.ts:69-70` (max lengths 200 / 16,384)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (fail-closed validation at domain boundary)

use crate::error::{TeamError, TeamErrorCode};

/// Maximum normalized character count for a task `subject` (`task-board.ts:69`).
pub const MAX_TASK_SUBJECT_CHARS: usize = 200;

/// Maximum normalized character count for a task `description` (`task-board.ts:70`).
pub const MAX_TASK_DESCRIPTION_CHARS: usize = 16_384;

/// Normalize one required human-authored string (`validation.ts:12-19`).
///
/// Trims surrounding whitespace, rejects empty strings and strings exceeding `max_length`
/// Unicode scalar values with `TEAM_INVALID_ARGUMENT`.
pub fn required_text(value: &str, field: &str, max_length: usize) -> Result<String, TeamError> {
    let location =
        "harness-team::validation::required_text (upstream: packages/team/agent-team/src/validation.ts:12-19)";
    let text = value.trim();
    if text.is_empty() {
        return Err(TeamError::new(
            TeamErrorCode::TeamInvalidArgument,
            format!("non-empty `{field}`"),
            format!("{field} must be non-empty"),
            location,
            format!("supply a non-empty string for `{field}`"),
        ));
    }
    if text.chars().count() > max_length {
        return Err(TeamError::new(
            TeamErrorCode::TeamInvalidArgument,
            format!("`{field}` length <= {max_length} characters"),
            format!("{field} exceeds {max_length} characters"),
            location,
            format!("shorten `{field}` to at most {max_length} characters"),
        ));
    }
    Ok(text.to_owned())
}

/// Normalize one workspace-relative advisory write-scope path prefix (`validation.ts:26-34`).
///
/// - Replaces `\` with `/`, strips one leading `./`, and strips trailing `/`.
/// - Rejects empty paths, leading `/` (absolute POSIX), Windows drive prefixes (`C:...`),
///   empty interior segments (`a//b`), and `.` or `..` segments with `TEAM_INVALID_WRITE_SCOPE`.
pub fn write_scope(value: &str) -> Result<String, TeamError> {
    let location =
        "harness-team::validation::write_scope (upstream: packages/team/agent-team/src/validation.ts:26-34)";
    let replaced = value.replace('\\', "/");
    let stripped_dot = replaced.strip_prefix("./").unwrap_or(&replaced);
    let normalized = stripped_dot.trim_end_matches('/');

    let bytes = normalized.as_bytes();
    let has_windows_drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    let invalid_segment = normalized
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..");

    if normalized.is_empty() || normalized.starts_with('/') || has_windows_drive || invalid_segment
    {
        return Err(TeamError::new(
            TeamErrorCode::TeamInvalidWriteScope,
            "workspace-relative path prefix without leading `/`, drive prefix, or `.`/`..` segments",
            format!("invalid workspace-relative write scope \"{value}\""),
            location,
            "use a normalized relative path prefix such as `crates/harness-team/src`",
        ));
    }
    Ok(normalized.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_text_and_write_scope_match_upstream_rules() {
        assert_eq!(required_text("  hello  ", "subject", 200).unwrap(), "hello");
        assert_eq!(
            required_text("   ", "subject", 200).unwrap_err().code,
            TeamErrorCode::TeamInvalidArgument
        );
        assert_eq!(
            required_text(&"x".repeat(201), "subject", 200).unwrap_err().code,
            TeamErrorCode::TeamInvalidArgument
        );

        assert_eq!(write_scope("./src\\team/").unwrap(), "src/team");
        assert_eq!(write_scope("crates/harness-team").unwrap(), "crates/harness-team");
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "C:\\Users\\a",
            "c:foo",
            "a//b",
            "a/./b",
            "a/../b",
            "..",
            ".",
        ] {
            assert_eq!(
                write_scope(bad).unwrap_err().code,
                TeamErrorCode::TeamInvalidWriteScope,
                "expected invalid write scope for {bad:?}"
            );
        }
    }
}
