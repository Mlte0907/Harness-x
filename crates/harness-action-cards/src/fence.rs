//! Linear-time fenced code block extractor for `action-card` blocks in assistant answers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/action-cards/src/fence.ts:1-66`
//!     (`ACTION_CARD_FENCE`, `OPENING`, `languageOf`, `opened`, `actionCardFences`)
//!   - Tests mirrored: `upstream/dsh/packages/interaction/action-cards/tests/fence.spec.ts:1-35`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (zero regex backtracking, O(N) byte scanner,
//!     UTF-8 boundary-safe slicing, input byte & fence count DoS caps, zero panics)

use crate::error::{ActionCardError, ActionCardErrorCode};
use crate::types::{ACTION_CARD_FENCE, MAX_FENCES_PER_TEXT, MAX_FENCE_TEXT_BYTES};

struct OpenFence {
    marker_byte: u8,
    marker_len: usize,
    closing_indent: usize,
    outdent: usize,
    content: Option<Vec<String>>,
}

/// Lowercased leading `[A-Za-z0-9_-]` prefix of a trimmed info string (`fence.ts:18-20`).
fn language_of(info: &str) -> String {
    let trimmed = info.trim();
    let end = trimmed
        .bytes()
        .take_while(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        .count();
    trimmed
        .get(..end)
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Parse optional CommonMark list item prefix `(?:[-+*]|\d{1,9}[.)]) {1,4}` (`fence.ts:8`).
fn match_list_item(rest: &[u8]) -> Option<usize> {
    let first = *rest.first()?;
    let after_marker = match first {
        b'-' | b'+' | b'*' => 1usize,
        b'0'..=b'9' => {
            let digits = rest
                .iter()
                .take(9)
                .take_while(|&&b| b.is_ascii_digit())
                .count();
            if digits == 0 {
                return None;
            }
            let punct = *rest.get(digits)?;
            if punct != b'.' && punct != b')' {
                return None;
            }
            digits.checked_add(1)?
        }
        _ => return None,
    };
    let spaces = rest
        .get(after_marker..)?
        .iter()
        .take(4)
        .take_while(|&&b| b == b' ')
        .count();
    if spaces == 0 {
        return None;
    }
    after_marker.checked_add(spaces)
}

/// Match fence opening (`fence.ts:8, 23-38`).
fn opened(line: &str) -> Option<OpenFence> {
    let bytes = line.as_bytes();
    let indent = bytes.iter().take(3).take_while(|&&b| b == b' ').count();
    let after_indent = bytes.get(indent..)?;

    // Try with optional list item marker first; only accept if followed by fence marker.
    let (item_len, marker_start) = if let Some(il) = match_list_item(after_indent) {
        let candidate = indent.checked_add(il)?;
        if matches!(bytes.get(candidate), Some(b'`' | b'~')) {
            (Some(il), candidate)
        } else {
            (None, indent)
        }
    } else {
        (None, indent)
    };

    let marker_byte = *bytes.get(marker_start)?;
    if marker_byte != b'`' && marker_byte != b'~' {
        return None;
    }
    let marker_len = bytes
        .get(marker_start..)?
        .iter()
        .take_while(|&&b| b == marker_byte)
        .count();
    if marker_len < 3 {
        return None;
    }
    let info_start = marker_start.checked_add(marker_len)?;
    let info = line.get(info_start..)?;
    if marker_byte == b'`' && info.as_bytes().contains(&b'`') {
        return None;
    }
    let width = indent.checked_add(item_len.unwrap_or(0))?;
    let closing_indent = if item_len.is_some() {
        width.checked_add(3)?
    } else {
        3
    };
    let is_action_card = language_of(info) == ACTION_CARD_FENCE;
    Some(OpenFence {
        marker_byte,
        marker_len,
        closing_indent,
        outdent: width,
        content: is_action_card.then(Vec::new),
    })
}

/// Match fence closing line `^ {0,closing_indent}{marker}{marker_len,}[ \t]*$` (`fence.ts:34`).
fn is_closing(fence: &OpenFence, line: &str) -> bool {
    let bytes = line.as_bytes();
    let leading_spaces = bytes.iter().take_while(|&&b| b == b' ').count();
    if leading_spaces > fence.closing_indent {
        return false;
    }
    let Some(after_spaces) = bytes.get(leading_spaces..) else {
        return false;
    };
    let markers = after_spaces
        .iter()
        .take_while(|&&b| b == fence.marker_byte)
        .count();
    if markers < fence.marker_len {
        return false;
    }
    let Some(trailing) = after_spaces.get(markers..) else {
        return false;
    };
    trailing.iter().all(|&b| b == b' ' || b == b'\t')
}

/// Strip up to `outdent` leading ASCII spaces (`fence.ts:35, 61`).
fn strip_outdent(line: &str, outdent: usize) -> &str {
    let strip = line
        .as_bytes()
        .iter()
        .take(outdent)
        .take_while(|&&b| b == b' ')
        .count();
    line.get(strip..).unwrap_or(line)
}

/// Split `text` on `\r?\n` exactly matching JS `text.split(/\r?\n/u)` (`fence.ts:54`).
fn split_crlf_lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            lines.push(text.get(start..end).unwrap_or(""));
            start = i.saturating_add(1);
        }
        i = i.saturating_add(1);
    }
    lines.push(text.get(start..).unwrap_or(""));
    lines
}

/// Extract the contents of fenced code blocks whose language is [`ACTION_CARD_FENCE`], in text
/// order (`fence.ts:51-66`).
///
/// Rejects texts exceeding [`MAX_FENCE_TEXT_BYTES`] or yielding more than [`MAX_FENCES_PER_TEXT`]
/// fences fail-closed with [`ActionCardErrorCode::LimitExceeded`].
pub fn action_card_fences(text: &str) -> Result<Vec<String>, ActionCardError> {
    let location = "harness-action-cards::fence::action_card_fences (fence.ts:51)";
    if text.len() > MAX_FENCE_TEXT_BYTES {
        return Err(ActionCardError::new(
            ActionCardErrorCode::LimitExceeded,
            "Answer text exceeds MAX_FENCE_TEXT_BYTES.",
            format!("<= {MAX_FENCE_TEXT_BYTES} bytes"),
            format!("{} bytes", text.len()),
            location,
            "bound assistant answer text length before fence extraction",
        ));
    }
    let mut found = Vec::new();
    let mut fence: Option<OpenFence> = None;

    for line in split_crlf_lines(text) {
        if let Some(ref mut open) = fence {
            if is_closing(open, line) {
                if let Some(lines) = open.content.take() {
                    if found.len() >= MAX_FENCES_PER_TEXT {
                        return Err(ActionCardError::new(
                            ActionCardErrorCode::LimitExceeded,
                            "Extracted action-card fences exceeded MAX_FENCES_PER_TEXT.",
                            format!("<= {MAX_FENCES_PER_TEXT} fences"),
                            format!(">{MAX_FENCES_PER_TEXT} fences"),
                            location,
                            "limit the number of action-card fences per answer",
                        ));
                    }
                    found.push(lines.join("\n"));
                }
                fence = None;
            } else if let Some(ref mut content) = open.content {
                content.push(strip_outdent(line, open.outdent).to_owned());
            }
        } else {
            fence = opened(line);
        }
    }

    if let Some(open) = fence {
        if let Some(lines) = open.content {
            if found.len() >= MAX_FENCES_PER_TEXT {
                return Err(ActionCardError::new(
                    ActionCardErrorCode::LimitExceeded,
                    "Extracted action-card fences exceeded MAX_FENCES_PER_TEXT.",
                    format!("<= {MAX_FENCES_PER_TEXT} fences"),
                    format!(">{MAX_FENCES_PER_TEXT} fences"),
                    location,
                    "limit the number of action-card fences per answer",
                ));
            }
            found.push(lines.join("\n"));
        }
    }

    Ok(found)
}
