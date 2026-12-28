//! `@file` token grammar shared by terminal and web clients.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference/src/grammar.ts:1-45`
//!     (`activeAtToken`, `formatFileMention`)
//!   - `upstream/dsh/packages/context/file-reference-local/tests/search.spec.ts:79-103`
//!     (boundary/quoted mentions, email rejection, mention formatting and unsafe character rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 boundary safety, checked arithmetic, DoS byte
//!     caps, zero panic on all public inputs)
//! - **Known Differences (`docs/tasks/M2-batch16.yaml`)**:
//!   - Upstream `activeAtToken(line, cursorCol)` slices a JS UTF-16 string via `line.slice(0, cursorCol)`.
//!     Rust interprets `cursor_col` as a Unicode scalar (`char`) column clamped to the line length,
//!     avoiding panics on non-boundary indices or out-of-range columns.

use crate::types::{ActiveAtToken, FileReferenceCandidate, FileReferenceKind};

/// Maximum editor line byte length accepted by [`active_at_token`] (DoS guard).
pub const MAX_LINE_BYTES: usize = 65_536;
/// Maximum path query byte length accepted by grammar/ranking/search (DoS guard).
pub const MAX_QUERY_BYTES: usize = 4_096;
/// Maximum candidate path byte length accepted by grammar/ranking/index (DoS guard).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Matches ECMA-262 `\s` in Unicode mode (`WhiteSpace` + `LineTerminator`) used by
/// `grammar.ts:18,21,41`.
pub(crate) fn is_js_whitespace(ch: char) -> bool {
    matches!(
        ch,
        '\u{0009}' // TAB
        | '\u{000A}' // LF
        | '\u{000B}' // VT
        | '\u{000C}' // FF
        | '\u{000D}' // CR
        | '\u{0020}' // SPACE
        | '\u{00A0}' // NBSP
        | '\u{1680}' // OGHAM SPACE MARK
        | '\u{2000}'..='\u{200A}' // EN QUAD .. HAIR SPACE
        | '\u{2028}' // LINE SEPARATOR
        | '\u{2029}' // PARAGRAPH SEPARATOR
        | '\u{202F}' // NARROW NO-BREAK SPACE
        | '\u{205F}' // MEDIUM MATHEMATICAL SPACE
        | '\u{3000}' // IDEOGRAPHIC SPACE
        | '\u{FEFF}' // BOM / ZWNBSP
    )
}

/// Returns `true` for control characters or `"` rejected by `formatFileMention`
/// (`grammar.ts:40`: `/[\u0000-\u001f\u007f-\u009f"]/u`).
fn is_forbidden_mention_char(ch: char) -> bool {
    ('\u{0000}'..='\u{001f}').contains(&ch)
        || ('\u{007f}'..='\u{009f}').contains(&ch)
        || ch == '"'
}

/// Slice `line` up to `cursor_col` Unicode scalar values without panicking on out-of-range
/// columns or multi-byte UTF-8 boundaries.
fn slice_to_char_col(line: &str, cursor_col: usize) -> &str {
    match line.char_indices().nth(cursor_col) {
        Some((byte_idx, _)) => line.get(..byte_idx).unwrap_or(line),
        None => line,
    }
}

/// Extract an `@path` or `@"path with spaces` token at the cursor
/// (`upstream/dsh/packages/context/file-reference/src/grammar.ts:16-24`).
///
/// An `@` inside another token, such as an email address, is not a completion trigger.
/// `cursor_col` is interpreted as a Unicode scalar (`char`) column and clamped safely to the line.
/// Returns `None` if `line.len() > MAX_LINE_BYTES`, if the extracted query exceeds
/// `MAX_QUERY_BYTES`, or if the cursor is outside an `@` token.
pub fn active_at_token(line: &str, cursor_col: usize) -> Option<ActiveAtToken> {
    if line.len() > MAX_LINE_BYTES || cursor_col == 0 {
        return None;
    }
    let before_cursor = slice_to_char_col(line, cursor_col);
    if before_cursor.is_empty() {
        return None;
    }

    // Branch 1: /(?:^|\s)(@"([^"]*))$/u (`grammar.ts:18-20`).
    // Because `[^"]*` runs to `$`, the opening `"` of `@"` must be the rightmost `"` in
    // `before_cursor`, immediately preceded by `@` at start-of-line or after whitespace.
    if let Some(quote_pos) = before_cursor.rfind('"') {
        if let Some(at_pos) = quote_pos.checked_sub(1) {
            let at_is_at_sign = before_cursor.as_bytes().get(at_pos) == Some(&b'@');
            if at_is_at_sign {
                let boundary_ok = at_pos == 0
                    || before_cursor
                        .get(..at_pos)
                        .and_then(|head| head.chars().next_back())
                        .is_some_and(is_js_whitespace);
                if boundary_ok {
                    let query_start = quote_pos.checked_add(1)?;
                    let prefix = before_cursor.get(at_pos..)?;
                    let query = before_cursor.get(query_start..)?;
                    if query.len() > MAX_QUERY_BYTES {
                        return None;
                    }
                    return Some(ActiveAtToken {
                        prefix: prefix.to_owned(),
                        query: query.to_owned(),
                        quoted: true,
                    });
                }
            }
        }
    }

    // Branch 2: /(?:^|\s)(@([^\s]*))$/u (`grammar.ts:21-23`).
    // Because `[^\s]*` runs to `$`, the `@` must sit immediately after the rightmost whitespace
    // character in `before_cursor` (or at byte 0 if there is no whitespace).
    let token_start = match before_cursor
        .char_indices()
        .rev()
        .find(|&(_, ch)| is_js_whitespace(ch))
    {
        Some((ws_idx, ws_ch)) => ws_idx.checked_add(ws_ch.len_utf8())?,
        None => 0,
    };
    let token = before_cursor.get(token_start..)?;
    let query = token.strip_prefix('@')?;
    if query.len() > MAX_QUERY_BYTES {
        return None;
    }
    Some(ActiveAtToken {
        prefix: token.to_owned(),
        query: query.to_owned(),
        quoted: false,
    })
}

/// Format a selected path as prompt text
/// (`upstream/dsh/packages/context/file-reference/src/grammar.ts:34-45`).
///
/// Whitespace uses the quoted `@"path"` grammar; a quoted directory keeps that quote open after
/// its trailing slash so completion can descend another level. Returns `None` for paths containing
/// C0/C1 control characters (`U+0000..=U+001F`, `U+007F..=U+009F`), `"` characters, or exceeding
/// [`MAX_PATH_BYTES`].
pub fn format_file_mention(
    candidate: &FileReferenceCandidate,
    preserve_quote: bool,
) -> Option<String> {
    if candidate.path.len() > MAX_PATH_BYTES {
        return None;
    }
    if candidate.path.chars().any(is_forbidden_mention_char) {
        return None;
    }
    let quoted = preserve_quote || candidate.path.chars().any(is_js_whitespace);
    let is_dir = candidate.kind == FileReferenceKind::Directory;
    let extra = if quoted {
        if is_dir {
            3 // '@"' + '/'
        } else {
            3 // '@"' + '"'
        }
    } else if is_dir {
        2 // '@' + '/'
    } else {
        1 // '@'
    };
    let cap = candidate.path.len().checked_add(extra)?;
    let mut out = String::with_capacity(cap);
    if !quoted {
        out.push('@');
        out.push_str(&candidate.path);
        if is_dir {
            out.push('/');
        }
        return Some(out);
    }
    out.push_str("@\"");
    out.push_str(&candidate.path);
    if is_dir {
        out.push('/');
    } else {
        out.push('"');
    }
    Some(out)
}
