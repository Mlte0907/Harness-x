//! Pure-`std` text normalization, per-code-point folding, UTF-16 offset tracking, CJK bigram
//! extraction, and UTF-8 scalar-boundary truncation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:1-196`
//!     (`FoldedText`, `TextFolder`, `cleanText`, `codePointLength`, `isCjk`, `cjkGrams`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/extract.ts:47-58`
//!     (`truncateUtf8`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, UTF-8 scalar boundary safety,
//!     bounded allocations)
//! - **Known Differences (`known_differences`)**:
//!   - Pure Rust `std` has no NFC/NFKC or full Unicode case-folding table (`unicode-case-folding`).
//!     `clean_text` performs NUL-to-space replacement, whitespace run collapsing, and trimming
//!     without NFC composition.
//!   - `TextFolder::fold_code_point` approximates `caseFold(cp.normalize('NFKC'))` with
//!     per-code-point `char::to_lowercase()`, which preserves the critical upstream invariant
//!     (`text.ts:4-6`) that every code point folds independently so any substring of `text` folds
//!     to a substring of `folded` (e.g., Greek `Σ` always folds to `σ`, never context-dependent
//!     final `ς`), while differing on full case-fold / compatibility cases such as `ß` vs `ss`,
//!     `ς` vs `σ`, and NFKC ligatures like `ﬁ` vs `fi`.

/// Folded text paired with the source UTF-16 code-unit interval `[starts[i], ends[i])` for every
/// folded UTF-16 code unit `i`
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:17-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldedText {
    /// Folded text, identical to [`TextFolder::fold_text`] applied to the source.
    pub folded: String,
    /// `starts[i]` is the source UTF-16 offset of the code point that produced folded UTF-16 unit
    /// `i`; `starts[folded_utf16_len]` equals the source UTF-16 length.
    pub starts: Vec<usize>,
    /// `ends[i]` is the source UTF-16 offset just after that code point;
    /// `ends[folded_utf16_len]` equals the source UTF-16 length.
    pub ends: Vec<usize>,
    /// Mapping from UTF-8 byte boundary index in `folded` to UTF-16 unit index in `folded`.
    /// Stored as `(byte_offset, utf16_offset)` for non-ASCII folded strings (empty when ASCII,
    /// where byte offset == UTF-16 unit offset).
    utf8_to_utf16: Vec<(usize, usize)>,
}

impl FoldedText {
    /// Convert a valid UTF-8 char-boundary byte offset in `self.folded` into its UTF-16 code-unit
    /// offset without panicking.
    pub fn folded_byte_to_utf16(&self, byte_idx: usize) -> Option<usize> {
        if byte_idx > self.folded.len() || !self.folded.is_char_boundary(byte_idx) {
            return None;
        }
        if self.utf8_to_utf16.is_empty() {
            // Pure ASCII fast path: byte offset == UTF-16 code-unit offset.
            return Some(byte_idx);
        }
        self.utf8_to_utf16
            .binary_search_by_key(&byte_idx, |&(b, _)| b)
            .ok()
            .and_then(|pos| self.utf8_to_utf16.get(pos).map(|&(_, u16_off)| u16_off))
    }

    /// Map a half-open UTF-8 byte range `[start_byte, end_byte)` in `self.folded` back to a
    /// half-open UTF-16 code-unit range `[src_start, src_end)` in the original source string.
    pub fn source_utf16_span(&self, start_byte: usize, end_byte: usize) -> Option<(usize, usize)> {
        if start_byte >= end_byte {
            return None;
        }
        let u16_start = self.folded_byte_to_utf16(start_byte)?;
        let u16_end = self.folded_byte_to_utf16(end_byte)?;
        let last_u16 = u16_end.checked_sub(1)?;
        let src_start = *self.starts.get(u16_start)?;
        let src_end = *self.ends.get(last_u16)?;
        Some((src_start, src_end))
    }
}

/// Stateless pure-`std` text folder approximating upstream `TextFolder`
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:30-149`).
#[derive(Debug, Clone, Copy, Default)]
pub struct TextFolder;

impl TextFolder {
    /// Create a new pure-`std` text folder.
    pub const fn new() -> Self {
        Self
    }

    /// Fold one Unicode scalar value independently (`text.ts:43-50`).
    ///
    /// Approximates `caseFold(cp.normalize('NFKC'))` via `char::to_lowercase()`, which maps each
    /// code point independently so substring folding invariance holds.
    pub fn fold_code_point(&self, ch: char) -> String {
        if ch.is_ascii() {
            return (ch.to_ascii_lowercase()).to_string();
        }
        ch.to_lowercase().collect()
    }

    /// Fold `text` for matching (`text.ts:57-83`).
    ///
    /// Uses an ASCII fast path; for non-ASCII, applies [`Self::fold_code_point`] to every scalar
    /// value independently (matching `text.ts:4-6`).
    pub fn fold_text(&self, text: &str) -> String {
        if text.is_ascii() {
            return text.to_ascii_lowercase();
        }
        let mut out = String::with_capacity(text.len());
        for ch in text.chars() {
            if ch.is_ascii() {
                out.push(ch.to_ascii_lowercase());
            } else {
                for lower in ch.to_lowercase() {
                    out.push(lower);
                }
            }
        }
        out
    }

    /// Whether `text` contains any code point whose independent fold may differ from `str::to_lowercase()`
    /// (e.g., Greek capital sigma `Σ` U+03A3 which `str::to_lowercase()` lowercases contextually
    /// to final sigma `ς`, or non-BMP code points) (`text.ts:92-112`).
    pub fn folds_beyond_lowercase(&self, text: &str) -> bool {
        if text.is_ascii() {
            return false;
        }
        for ch in text.chars() {
            if ch == '\u{03A3}' || (ch as u32) > 0xFFFF {
                return true;
            }
        }
        false
    }

    /// Fold `text` and record source UTF-16 offsets for every folded UTF-16 code unit
    /// (`text.ts:120-137`).
    pub fn fold_with_offsets(&self, text: &str) -> FoldedText {
        if text.is_ascii() {
            let folded = text.to_ascii_lowercase();
            let len = folded.len();
            let mut starts = Vec::with_capacity(len.saturating_add(1));
            let mut ends = Vec::with_capacity(len.saturating_add(1));
            for i in 0..len {
                starts.push(i);
                ends.push(i.saturating_add(1));
            }
            starts.push(len);
            ends.push(len);
            return FoldedText {
                folded,
                starts,
                ends,
                utf8_to_utf16: Vec::new(),
            };
        }

        let mut folded = String::with_capacity(text.len());
        let mut starts = Vec::with_capacity(text.len().saturating_add(1));
        let mut ends = Vec::with_capacity(text.len().saturating_add(1));
        let mut utf8_to_utf16 = Vec::with_capacity(text.len().saturating_add(1));
        let mut src_u16_offset: usize = 0;
        let mut folded_u16_offset: usize = 0;

        for ch in text.chars() {
            let ch_u16_len = ch.len_utf16();
            let src_u16_end = src_u16_offset.saturating_add(ch_u16_len);
            if ch.is_ascii() {
                let lower = ch.to_ascii_lowercase();
                utf8_to_utf16.push((folded.len(), folded_u16_offset));
                folded.push(lower);
                starts.push(src_u16_offset);
                ends.push(src_u16_end);
                folded_u16_offset = folded_u16_offset.saturating_add(1);
            } else {
                for lower in ch.to_lowercase() {
                    let lower_u16_len = lower.len_utf16();
                    utf8_to_utf16.push((folded.len(), folded_u16_offset));
                    folded.push(lower);
                    for _ in 0..lower_u16_len {
                        starts.push(src_u16_offset);
                        ends.push(src_u16_end);
                    }
                    folded_u16_offset = folded_u16_offset.saturating_add(lower_u16_len);
                }
            }
            src_u16_offset = src_u16_end;
        }
        utf8_to_utf16.push((folded.len(), folded_u16_offset));
        starts.push(src_u16_offset);
        ends.push(src_u16_offset);

        FoldedText {
            folded,
            starts,
            ends,
            utf8_to_utf16,
        }
    }
}

/// Normalize extracted text for storage: replace NUL (`\0`) with space, collapse every whitespace
/// run into a single ASCII space `' '`, and trim leading/trailing whitespace
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:151-159`).
///
/// Known difference: NFC composition is not performed in pure `std`.
pub fn clean_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(4096));
    let mut in_space = true; // suppresses leading whitespace
    for ch in text.chars() {
        if ch == '\0' || ch.is_whitespace() {
            if !in_space {
                out.push(' ');
                in_space = true;
            }
        } else {
            out.push(ch);
            in_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Count the Unicode scalar values (code points) of `text`
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:161-170`).
pub fn code_point_length(text: &str) -> usize {
    text.chars().count()
}

/// Return whether a Unicode scalar value belongs to Han, Hiragana, Katakana, or Hangul scripts
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:169-178`).
pub const fn is_cjk_char(ch: char) -> bool {
    let cp = ch as u32;
    // Han (Unified Ideographs, Extensions A–I, Compatibility Ideographs, Radicals, Han numerals)
    let is_han = matches!(
        cp,
        0x2E80..=0x2EF3
            | 0x2F00..=0x2FD5
            | 0x3005
            | 0x3007
            | 0x3021..=0x3029
            | 0x3038..=0x303B
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xF900..=0xFAFF
            | 0x20000..=0x2A6DF
            | 0x2A700..=0x2B73F
            | 0x2B740..=0x2B81F
            | 0x2B820..=0x2CEAF
            | 0x2CEB0..=0x2EBEF
            | 0x2EBF0..=0x2EE5F
            | 0x2F800..=0x2FA1F
            | 0x30000..=0x3134F
            | 0x31350..=0x323AF
    );
    // Hiragana
    let is_hiragana = matches!(
        cp,
        0x3041..=0x3096
            | 0x309D..=0x309F
            | 0x1B001..=0x1B11F
            | 0x1B132
            | 0x1B150..=0x1B152
            | 0x1F200
    );
    // Katakana
    let is_katakana = matches!(
        cp,
        0x30A1..=0x30FA
            | 0x30FD..=0x30FF
            | 0x31F0..=0x31FF
            | 0x32D0..=0x32FE
            | 0x3300..=0x3357
            | 0xFF66..=0xFF6F
            | 0xFF71..=0xFF9D
            | 0x1B000
            | 0x1B120..=0x1B122
            | 0x1B155
            | 0x1B164..=0x1B167
    );
    // Hangul (Syllables, Jamo, Compatibility Jamo, Extended-A/B, Halfwidth, Enclosed)
    let is_hangul = matches!(
        cp,
        0x1100..=0x11FF
            | 0x3131..=0x318E
            | 0x3200..=0x321E
            | 0x3260..=0x327E
            | 0xA960..=0xA97C
            | 0xAC00..=0xD7A3
            | 0xD7B0..=0xD7C6
            | 0xD7CB..=0xD7FB
            | 0xFFA0..=0xFFBE
            | 0xFFC2..=0xFFC7
            | 0xFFCA..=0xFFCF
            | 0xFFD2..=0xFFD7
            | 0xFFDA..=0xFFDC
    );
    is_han || is_hiragana || is_katakana || is_hangul
}

/// Whether `folded` is non-empty and consists solely of Han, Hiragana, Katakana, or Hangul code
/// points (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:171-178`).
pub fn is_cjk(folded: &str) -> bool {
    !folded.is_empty() && folded.chars().all(is_cjk_char)
}

/// Space-separated CJK grams of `folded`: each pair of adjacent characters in a CJK run, plus the
/// run's last character alone, so every 1- and 2-character CJK substring is a token or prefix
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:180-196`).
pub fn cjk_grams(folded: &str) -> String {
    let mut grams: Vec<String> = Vec::new();
    let mut run: Vec<char> = Vec::new();

    let flush_run = |run: &mut Vec<char>, grams: &mut Vec<String>| {
        if run.is_empty() {
            return;
        }
        for pair in run.windows(2) {
            if let [a, b] = pair {
                let mut token = String::with_capacity(a.len_utf8().saturating_add(b.len_utf8()));
                token.push(*a);
                token.push(*b);
                grams.push(token);
            }
        }
        if let Some(&last) = run.last() {
            grams.push(last.to_string());
        }
        run.clear();
    };

    for ch in folded.chars() {
        if is_cjk_char(ch) {
            run.push(ch);
        } else {
            flush_run(&mut run, &mut grams);
        }
    }
    flush_run(&mut run, &mut grams);
    grams.join(" ")
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes on a valid Unicode scalar boundary
/// (`upstream/dsh/packages/session-search/session-search-sqlite/src/extract.ts:47-58`).
///
/// When `max_bytes == 0`, returns the complete string unchanged.
pub fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if max_bytes == 0 || text.len() <= max_bytes {
        return text;
    }
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next = idx.saturating_add(ch.len_utf8());
        if next > max_bytes {
            break;
        }
        end = next;
    }
    text.get(..end).unwrap_or("")
}
