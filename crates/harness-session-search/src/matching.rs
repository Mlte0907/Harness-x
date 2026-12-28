//! Substring matching: query term compilation, trigram/CJK candidate expressions, exact match
//! verification, relevance scoring, and UTF-16 highlighted excerpt generation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/match.ts:1-344`
//!     (`TRIGRAM_LENGTH`, `MAX_TRIGRAMS`, `TRACKED_OCCURRENCES`, `PHRASE_GAP`, `QueryTerm`,
//!     `CompiledQuery`, `compileQuery`, `trigramExpression`, `TextMatch`, `matchText`, `analyze`,
//!     `longestRun`, `shortestCover`, `matchScore`, `buildExcerpt`, `mergeSpans`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, zero panic on arbitrary UTF-8 /
//!     minimal `max_chars` / overflow / empty inputs, DoS bounds)

use std::collections::HashSet;

use crate::text::{clean_text, code_point_length, is_cjk, TextFolder};
use crate::types::SessionSearchHighlightSpan;

/// Folded terms shorter than this many code points have no trigram (`match.ts:11`).
pub const TRIGRAM_LENGTH: usize = 3;

/// Maximum trigram tokens one candidate expression emits (`match.ts:14`).
pub const MAX_TRIGRAMS: usize = 24;

/// Occurrences recorded per term for run and proximity analysis (`match.ts:81`).
pub const TRACKED_OCCURRENCES: usize = 64;

/// Maximum non-word UTF-16 code units allowed between consecutive phrase terms (`match.ts:84`).
pub const PHRASE_GAP: usize = 3;

/// Hard cap on distinct compiled query terms to bound quadratic proximity work (`own-design`).
pub const MAX_QUERY_TERMS: usize = 64;

/// One compiled query term: a quoted phrase or a whitespace-delimited word (`match.ts:19-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryTerm {
    /// Folded term text, matched as a substring of folded stored text.
    pub folded: String,
    /// Unicode code-point length of `folded`.
    pub length: usize,
}

/// Compiled search query (`match.ts:27-34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledQuery {
    /// Distinct terms in query order.
    pub terms: Vec<QueryTerm>,
    /// FTS5 trigram AND expression for terms of >= 3 code points, bounded by `MAX_TRIGRAMS`.
    pub trigrams: Option<String>,
    /// FTS5 CJK-gram AND expression when `trigrams` is `None` and every term is CJK.
    pub cjk: Option<String>,
}

/// Split a query into terms (`match.ts:44-59`).
///
/// A quoted span `"..."` is one term and may contain spaces; an unclosed quote extends to the end
/// of the query. Other tokens split on whitespace. Empty/duplicate folded terms are dropped.
/// Returns `None` when no non-empty term remains.
pub fn compile_query(query: &str, folder: &TextFolder) -> Option<CompiledQuery> {
    let normalized = clean_text(query);
    let mut seen: HashSet<String> = HashSet::new();
    let mut terms: Vec<QueryTerm> = Vec::new();

    for raw in tokenize_query(&normalized) {
        if terms.len() >= MAX_QUERY_TERMS {
            break;
        }
        let folded = folder.fold_text(raw.trim());
        if folded.is_empty() || seen.contains(&folded) {
            continue;
        }
        let length = code_point_length(&folded);
        seen.insert(folded.clone());
        terms.push(QueryTerm { folded, length });
    }

    if terms.is_empty() {
        return None;
    }

    let trigrams = trigram_expression(&terms);
    let cjk = if trigrams.is_none() && terms.iter().all(|t| is_cjk(&t.folded)) {
        let expr = terms
            .iter()
            .map(|t| {
                let escaped = t.folded.replace('"', "\"\"");
                if t.length == 1 {
                    format!("\"{escaped}\"*")
                } else {
                    format!("\"{escaped}\"")
                }
            })
            .collect::<Vec<_>>()
            .join(" AND ");
        Some(expr)
    } else {
        None
    };

    Some(CompiledQuery {
        terms,
        trigrams,
        cjk,
    })
}

/// Matches JS `/"([^"]*)"?|(\S+)/gu` on whitespace-normalized input (`match.ts:48`).
fn tokenize_query(normalized: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let bytes = normalized.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;

    while i < len {
        // Skip whitespace
        let Some(rest) = normalized.get(i..) else {
            break;
        };
        let mut ws_advance = 0usize;
        for ch in rest.chars() {
            if ch.is_whitespace() {
                ws_advance = ws_advance.saturating_add(ch.len_utf8());
            } else {
                break;
            }
        }
        i = i.saturating_add(ws_advance);
        if i >= len {
            break;
        }

        if bytes.get(i) == Some(&b'"') {
            // Quoted phrase: `"([^"]*)"?` (unclosed quote runs to end of string).
            let content_start = i.saturating_add(1);
            let tail = normalized.get(content_start..).unwrap_or("");
            if let Some(rel_end) = tail.find('"') {
                let content_end = content_start.saturating_add(rel_end);
                if let Some(slice) = normalized.get(content_start..content_end) {
                    tokens.push(slice);
                }
                i = content_end.saturating_add(1);
            } else {
                tokens.push(tail);
                i = len;
            }
        } else {
            // Unquoted token: `\S+`
            let start = i;
            let tail = normalized.get(start..).unwrap_or("");
            let mut tok_len = 0usize;
            for ch in tail.chars() {
                if ch.is_whitespace() {
                    break;
                }
                tok_len = tok_len.saturating_add(ch.len_utf8());
            }
            let end = start.saturating_add(tok_len);
            if let Some(slice) = normalized.get(start..end) {
                tokens.push(slice);
            }
            i = end;
        }
    }

    tokens
}

/// Build an FTS5 trigram AND expression sampled evenly across terms, strictly capped at
/// [`MAX_TRIGRAMS`] (`match.ts:61-78`).
fn trigram_expression(terms: &[QueryTerm]) -> Option<String> {
    let mut per_term: Vec<Vec<String>> = Vec::new();
    for term in terms {
        if term.length < TRIGRAM_LENGTH {
            continue;
        }
        let points: Vec<char> = term.folded.chars().collect();
        let mut dedup_seen: HashSet<String> = HashSet::new();
        let mut grams: Vec<String> = Vec::new();
        for win in points.windows(TRIGRAM_LENGTH) {
            let g: String = win.iter().collect();
            if dedup_seen.insert(g.clone()) {
                grams.push(g);
            }
        }
        if !grams.is_empty() {
            per_term.push(grams);
        }
    }
    if per_term.is_empty() {
        return None;
    }

    let share = (MAX_TRIGRAMS / per_term.len()).max(1);
    let mut chosen_set: HashSet<String> = HashSet::new();
    let mut chosen_ordered: Vec<String> = Vec::with_capacity(MAX_TRIGRAMS);

    for grams in &per_term {
        if chosen_ordered.len() >= MAX_TRIGRAMS {
            break;
        }
        // ceil(grams.len() / share) without overflow
        let stride = grams.len().div_ceil(share).max(1);
        let mut at = 0usize;
        while at < grams.len() && chosen_ordered.len() < MAX_TRIGRAMS {
            if let Some(gram) = grams.get(at) {
                if chosen_set.insert(gram.clone()) {
                    chosen_ordered.push(gram.clone());
                }
            }
            match at.checked_add(stride) {
                Some(next) => at = next,
                None => break,
            }
        }
        if chosen_ordered.len() < MAX_TRIGRAMS {
            if let Some(last) = grams.last() {
                if chosen_set.insert(last.clone()) {
                    chosen_ordered.push(last.clone());
                }
            }
        }
    }

    if chosen_ordered.is_empty() {
        return None;
    }

    let expr = chosen_ordered
        .iter()
        .map(|gram| format!("\"{}\"", gram.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" AND ");
    Some(expr)
}

/// Exact-match facts of one stored text for a compiled query (`match.ts:87-103`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMatch {
    /// Non-overlapping occurrences of all terms together.
    pub hits: usize,
    /// Whether the whole folded text equals the query terms joined by single spaces.
    pub whole: bool,
    /// Word-boundary class per term in query order: `2` both ends, `1` start only, `0` neither.
    pub words: Vec<u8>,
    /// Folded UTF-16 code units of the longest run of consecutive query terms in query order
    /// (at least the longest term).
    pub run: usize,
    /// Folded UTF-16 code units of the shortest stretch holding every term.
    pub span: usize,
    /// Folded UTF-16 code units of all terms together.
    pub query: usize,
    /// UTF-16 code-unit length of the folded text.
    pub length: usize,
}

/// Internal analysis extending [`TextMatch`] with focus UTF-8 byte offset in folded text
/// (`match.ts:106-110`).
struct Analysis {
    text_match: TextMatch,
    /// UTF-8 byte offset in `folded` where the best stretch begins.
    focus_byte: usize,
}

/// Approximate `/[\p{L}\p{N}\p{M}_]/u` in pure `std` (`match.ts:16,112-118`).
fn is_word_char(ch: char) -> bool {
    if ch.is_alphabetic() || ch.is_numeric() || ch == '_' {
        return true;
    }
    let cp = ch as u32;
    // Common Unicode combining mark blocks (\p{M})
    matches!(
        cp,
        0x0300..=0x036F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
    )
}

/// Word-boundary score at a UTF-8 byte occurrence (`match.ts:120-126`).
fn boundary_class(folded: &str, at_byte: usize, term: &str) -> u8 {
    let prev_char = folded.get(..at_byte).and_then(|s| s.chars().next_back());
    let first_term_char = term.chars().next();
    let opens_word: u8 = match (first_term_char, prev_char) {
        (Some(t), Some(p)) if is_word_char(t) && is_word_char(p) => 0,
        _ => 1,
    };
    if opens_word == 0 {
        return 0;
    }
    let end_byte = at_byte.saturating_add(term.len());
    let next_char = folded.get(end_byte..).and_then(|s| s.chars().next());
    let last_term_char = term.chars().next_back();
    let closes_word: u8 = match (last_term_char, next_char) {
        (Some(t), Some(n)) if is_word_char(t) && is_word_char(n) => 0,
        _ => 1,
    };
    opens_word.saturating_add(closes_word)
}

/// Verify that every term occurs in `text` and return its exact-match facts (`match.ts:136-138`).
pub fn match_text(text: &str, terms: &[QueryTerm], folder: &TextFolder) -> Option<TextMatch> {
    if terms.is_empty() {
        return None;
    }
    let folded = folder.fold_text(text);
    analyze(&folded, terms).map(|a| a.text_match)
}

#[derive(Debug, Clone, Copy)]
struct Occ {
    byte: usize,
    utf16: usize,
}

/// Compute a fast byte-to-utf16 lookup for `folded` and map a UTF-8 byte offset to UTF-16 offset.
struct Utf16Index {
    is_ascii: bool,
    /// Sorted `(byte_offset, utf16_offset)` entries for non-ASCII strings.
    map: Vec<(usize, usize)>,
    total_utf16: usize,
}

impl Utf16Index {
    fn build(s: &str) -> Self {
        if s.is_ascii() {
            return Self {
                is_ascii: true,
                map: Vec::new(),
                total_utf16: s.len(),
            };
        }
        let mut map = Vec::with_capacity(s.len().saturating_add(1));
        let mut u16_off = 0usize;
        for (byte_idx, ch) in s.char_indices() {
            map.push((byte_idx, u16_off));
            u16_off = u16_off.saturating_add(ch.len_utf16());
        }
        map.push((s.len(), u16_off));
        Self {
            is_ascii: false,
            map,
            total_utf16: u16_off,
        }
    }

    fn byte_to_utf16(&self, byte_idx: usize) -> usize {
        if self.is_ascii {
            return byte_idx;
        }
        self.map
            .binary_search_by_key(&byte_idx, |&(b, _)| b)
            .ok()
            .and_then(|pos| self.map.get(pos).map(|&(_, u)| u))
            .unwrap_or(self.total_utf16)
    }
}

/// Exact analysis on folded text (`match.ts:144-180`).
fn analyze(folded: &str, terms: &[QueryTerm]) -> Option<Analysis> {
    if terms.is_empty() {
        return None;
    }
    let u16_idx = Utf16Index::build(folded);
    let mut hits: usize = 0;
    let mut words: Vec<u8> = Vec::with_capacity(terms.len());
    let mut positions: Vec<Vec<Occ>> = Vec::with_capacity(terms.len());
    let mut term_u16_lens: Vec<usize> = Vec::with_capacity(terms.len());

    for qt in terms {
        let term = qt.folded.as_str();
        if term.is_empty() {
            return None;
        }
        let Some(first_rel) = folded.find(term) else {
            return None;
        };
        let mut at = first_rel;
        let mut best: u8 = 0;
        let mut found: Vec<Occ> = Vec::new();
        loop {
            hits = hits.saturating_add(1);
            if best < 2 {
                best = best.max(boundary_class(folded, at, term));
            }
            if found.len() < TRACKED_OCCURRENCES {
                found.push(Occ {
                    byte: at,
                    utf16: u16_idx.byte_to_utf16(at),
                });
            }
            let next_start = match at.checked_add(term.len()) {
                Some(n) if n <= folded.len() => n,
                _ => break,
            };
            let Some(rest) = folded.get(next_start..) else {
                break;
            };
            match rest.find(term) {
                Some(rel) => match next_start.checked_add(rel) {
                    Some(pos) => at = pos,
                    None => break,
                },
                None => break,
            }
        }
        words.push(best);
        positions.push(found);
        term_u16_lens.push(term.encode_utf16().count());
    }

    let query: usize = term_u16_lens
        .iter()
        .copied()
        .fold(0usize, |acc, n| acc.saturating_add(n));
    let max_term_len = term_u16_lens.iter().copied().max().unwrap_or(0);

    let longest = longest_run(folded, terms, &positions, &term_u16_lens, &u16_idx);

    let (cover_span, cover_byte) = if terms.len() == 1 {
        let first_byte = positions
            .first()
            .and_then(|v| v.first())
            .map(|o| o.byte)
            .unwrap_or(0);
        (query, first_byte)
    } else if longest.terms == terms.len() {
        (longest.end_utf16.saturating_sub(longest.at_utf16), longest.at_byte)
    } else {
        shortest_cover(&positions, &term_u16_lens)
    };

    let expected_whole = terms
        .iter()
        .map(|t| t.folded.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let whole = folded == expected_whole;

    let focus_byte = if longest.terms >= 2 {
        longest.at_byte
    } else {
        cover_byte
    };

    Some(Analysis {
        text_match: TextMatch {
            hits,
            whole,
            words,
            run: longest.run_utf16.max(max_term_len),
            span: cover_span,
            query,
            length: u16_idx.total_utf16,
        },
        focus_byte,
    })
}

/// Find the byte offset where `next` starts after `end_byte`, skipping at most `PHRASE_GAP`
/// non-word UTF-16 code units (`match.ts:183-189`).
fn phrase_next(folded: &str, end_byte: usize, next: &str) -> Option<usize> {
    let tail = folded.get(end_byte..)?;
    if tail.starts_with(next) {
        return Some(end_byte);
    }
    let mut gap_utf16 = 0usize;
    let mut rel_byte = 0usize;
    for ch in tail.chars() {
        if is_word_char(ch) {
            return None;
        }
        rel_byte = rel_byte.saturating_add(ch.len_utf8());
        gap_utf16 = gap_utf16.saturating_add(ch.len_utf16());
        if gap_utf16 > PHRASE_GAP {
            return None;
        }
        let candidate = end_byte.checked_add(rel_byte)?;
        if folded.get(candidate..)?.starts_with(next) {
            return Some(candidate);
        }
    }
    None
}

struct Run {
    run_utf16: usize,
    terms: usize,
    at_byte: usize,
    at_utf16: usize,
    end_utf16: usize,
}

/// Longest chain of consecutive query terms in query order separated by short non-word gaps
/// (`match.ts:200-220`).
fn longest_run(
    folded: &str,
    terms: &[QueryTerm],
    positions: &[Vec<Occ>],
    term_u16_lens: &[usize],
    u16_idx: &Utf16Index,
) -> Run {
    let mut best = Run {
        run_utf16: 0,
        terms: 0,
        at_byte: 0,
        at_utf16: 0,
        end_utf16: 0,
    };
    if terms.len() < 2 {
        return best;
    }

    for first in 0..terms.len().saturating_sub(1) {
        let Some(first_positions) = positions.get(first) else {
            continue;
        };
        let Some(first_term) = terms.get(first) else {
            continue;
        };
        let first_u16 = term_u16_lens.get(first).copied().unwrap_or(0);

        for &start in first_positions {
            let mut end_byte = start.byte.saturating_add(first_term.folded.len());
            let mut end_utf16 = start.utf16.saturating_add(first_u16);
            let mut count = 1usize;
            let mut units = first_u16;

            for next in first.saturating_add(1)..terms.len() {
                let Some(next_term) = terms.get(next) else {
                    break;
                };
                let next_u16 = term_u16_lens.get(next).copied().unwrap_or(0);
                let Some(at_byte) = phrase_next(folded, end_byte, &next_term.folded) else {
                    break;
                };
                end_byte = at_byte.saturating_add(next_term.folded.len());
                end_utf16 = u16_idx.byte_to_utf16(at_byte).saturating_add(next_u16);
                count = count.saturating_add(1);
                units = units.saturating_add(next_u16);
            }

            if count >= 2 && units > best.run_utf16 {
                best = Run {
                    run_utf16: units,
                    terms: count,
                    at_byte: start.byte,
                    at_utf16: start.utf16,
                    end_utf16,
                };
            }
            if best.terms == terms.len() {
                return best;
            }
        }
    }
    best
}

/// Shortest stretch holding one tracked occurrence of every term (`match.ts:226-247`).
/// Returns `(span_utf16, start_byte)`.
fn shortest_cover(positions: &[Vec<Occ>], term_u16_lens: &[usize]) -> (usize, usize) {
    let mut all: Vec<(Occ, usize)> = Vec::new();
    for (term_idx, found) in positions.iter().enumerate() {
        for &occ in found {
            all.push((occ, term_idx));
        }
    }
    all.sort_by_key(|(occ, _)| occ.utf16);

    let total_terms = positions.len();
    let mut in_window: Vec<usize> = vec![0; total_terms];
    let mut covered = 0usize;
    let mut left = 0usize;
    let mut best_span = usize::MAX;
    let mut best_byte = 0usize;

    for &(entry_occ, entry_term) in &all {
        if let Some(slot) = in_window.get_mut(entry_term) {
            if *slot == 0 {
                covered = covered.saturating_add(1);
            }
            *slot = slot.saturating_add(1);
        }
        while covered == total_terms {
            let Some(&(first_occ, first_term)) = all.get(left) else {
                break;
            };
            let entry_end = entry_occ
                .utf16
                .saturating_add(term_u16_lens.get(entry_term).copied().unwrap_or(0));
            let first_end = first_occ
                .utf16
                .saturating_add(term_u16_lens.get(first_term).copied().unwrap_or(0));
            let span = entry_end.max(first_end).saturating_sub(first_occ.utf16);
            if span < best_span {
                best_span = span;
                best_byte = first_occ.byte;
            }
            if let Some(slot) = in_window.get_mut(first_term) {
                *slot = slot.saturating_sub(1);
                if *slot == 0 {
                    covered = covered.saturating_sub(1);
                }
            }
            left = left.saturating_add(1);
        }
    }

    if best_span == usize::MAX {
        (0, 0)
    } else {
        (best_span, best_byte)
    }
}

/// Relevance score of one verified match before field weight (`match.ts:258-266`).
///
/// Guards against degenerate zero-valued inputs so it never returns `NaN` or `Infinity`.
pub fn match_score(m: &TextMatch) -> f64 {
    if m.hits == 0 || m.words.is_empty() || m.query == 0 || m.span == 0 {
        return 0.0;
    }
    let occurrences = 1.0 + (m.hits as f64).ln();
    let words_sum: f64 = m.words.iter().map(|&w| f64::from(w)).sum();
    let words = words_sum / (m.words.len() as f64);
    let phrase = (m.run as f64) / (m.query as f64);
    let near = ((m.query as f64) / (m.span as f64)).min(1.0);
    let cohesion = 1.0 + 2.0 * phrase * phrase + 0.5 * near;
    let exactness = (if m.whole { 2.0 } else { 1.0 }) * (1.0 + 1.5 * words);
    let denom = 1.0 + ((m.length as f64) / 1000.0).ln_1p() * (1.0 - 0.5 * phrase);
    if !denom.is_finite() || denom <= 0.0 {
        return 0.0;
    }
    let score = occurrences * exactness * cohesion / denom;
    if score.is_finite() && score > 0.0 {
        score
    } else {
        0.0
    }
}

/// Output of [`build_excerpt`] (`match.ts:284`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Excerpt {
    /// Bounded excerpt of at most `max_chars` Unicode code points (including any leading/trailing
    /// `'…'` ellipses).
    pub snippet: String,
    /// Non-overlapping, ascending UTF-16 code-unit intervals within `snippet`.
    pub highlights: Vec<SessionSearchHighlightSpan>,
}

/// Build an excerpt of at most `max_chars` Unicode code points around the best stretch of a match
/// (`match.ts:279-325`).
///
/// Safe for all inputs including empty text, empty terms, `max_chars == 0..=2`, non-ASCII, CJK,
/// and astral (4-byte UTF-8 / 2-unit UTF-16) characters.
pub fn build_excerpt(
    text: &str,
    terms: &[QueryTerm],
    max_chars: usize,
    folder: &TextFolder,
) -> Excerpt {
    if text.is_empty() || max_chars == 0 {
        return Excerpt {
            snippet: String::new(),
            highlights: Vec::new(),
        };
    }

    let folded_text = folder.fold_with_offsets(text);
    let mut spans: Vec<SessionSearchHighlightSpan> = Vec::new();
    for qt in terms {
        let term = qt.folded.as_str();
        if term.is_empty() {
            continue;
        }
        let mut cursor = 0usize;
        while let Some(rest) = folded_text.folded.get(cursor..) {
            let Some(rel) = rest.find(term) else {
                break;
            };
            let Some(start_byte) = cursor.checked_add(rel) else {
                break;
            };
            let Some(end_byte) = start_byte.checked_add(term.len()) else {
                break;
            };
            if let Some((src_start, src_end)) = folded_text.source_utf16_span(start_byte, end_byte)
            {
                if src_start < src_end {
                    spans.push(SessionSearchHighlightSpan {
                        start: src_start,
                        end: src_end,
                    });
                }
            }
            cursor = end_byte;
        }
    }
    let all = merge_spans(&spans);

    // Collect code points with their UTF-8 byte offsets and UTF-16 unit offsets.
    let mut byte_offsets: Vec<usize> = Vec::new();
    let mut u16_offsets: Vec<usize> = Vec::new();
    let mut u16_acc = 0usize;
    for (byte_idx, ch) in text.char_indices() {
        byte_offsets.push(byte_idx);
        u16_offsets.push(u16_acc);
        u16_acc = u16_acc.saturating_add(ch.len_utf16());
    }
    let total = byte_offsets.len();
    byte_offsets.push(text.len());
    u16_offsets.push(u16_acc);

    if total <= max_chars {
        return Excerpt {
            snippet: text.to_owned(),
            highlights: all,
        };
    }

    if max_chars == 1 {
        return Excerpt {
            snippet: "…".to_owned(),
            highlights: Vec::new(),
        };
    }

    let focus_unit = match analyze(&folded_text.folded, terms) {
        Some(a) => folded_text
            .folded_byte_to_utf16(a.focus_byte)
            .and_then(|u16_pos| folded_text.starts.get(u16_pos).copied())
            .unwrap_or(0),
        None => all.first().map(|s| s.start).unwrap_or(0),
    };

    let mut match_point = 0usize;
    while match_point.saturating_add(1) < total {
        let next_u16 = u16_offsets
            .get(match_point.saturating_add(1))
            .copied()
            .unwrap_or(usize::MAX);
        if next_u16 <= focus_unit {
            match_point = match_point.saturating_add(1);
        } else {
            break;
        }
    }

    let fits = |start: usize, end: usize| -> bool {
        let left_ell = usize::from(start > 0);
        let right_ell = usize::from(end < total);
        end.saturating_sub(start)
            .saturating_add(left_ell)
            .saturating_add(right_ell)
            <= max_chars
    };

    let mut start_point = match_point.saturating_sub(max_chars / 4);
    let mut end_point = total.min(start_point.saturating_add(max_chars));
    while !fits(start_point, end_point) && end_point > start_point {
        end_point = end_point.saturating_sub(1);
    }
    if end_point == total {
        start_point = total.saturating_sub(max_chars);
        while !fits(start_point, total) && start_point < total {
            start_point = start_point.saturating_add(1);
        }
    }
    // Guard extreme small max_chars == 2 where start_point > 0 && end_point < total leaves 0 chars:
    if start_point == end_point && start_point > 0 && end_point < total {
        // Show one character + trailing ellipsis from start_point = 0 if needed, or clamp end_point
        if max_chars == 2 {
            start_point = 0;
            end_point = 1;
        }
    }

    let prefix = if start_point > 0 { "…" } else { "" };
    let suffix = if end_point < total { "…" } else { "" };
    let from_byte = byte_offsets.get(start_point).copied().unwrap_or(0);
    let to_byte = byte_offsets.get(end_point).copied().unwrap_or(from_byte);
    let from_u16 = u16_offsets.get(start_point).copied().unwrap_or(0);
    let to_u16 = u16_offsets.get(end_point).copied().unwrap_or(from_u16);
    let core = text.get(from_byte..to_byte).unwrap_or("");

    let mut snippet =
        String::with_capacity(prefix.len().saturating_add(core.len()).saturating_add(suffix.len()));
    snippet.push_str(prefix);
    snippet.push_str(core);
    snippet.push_str(suffix);

    let prefix_u16: usize = usize::from(!prefix.is_empty()); // '…'.len_utf16() == 1
    let visible: Vec<SessionSearchHighlightSpan> = all
        .into_iter()
        .filter(|span| span.end > from_u16 && span.start < to_u16)
        .filter_map(|span| {
            let start = span
                .start
                .max(from_u16)
                .saturating_sub(from_u16)
                .checked_add(prefix_u16)?;
            let end = span
                .end
                .min(to_u16)
                .saturating_sub(from_u16)
                .checked_add(prefix_u16)?;
            if start < end {
                Some(SessionSearchHighlightSpan { start, end })
            } else {
                None
            }
        })
        .collect();

    Excerpt {
        snippet,
        highlights: merge_spans(&visible),
    }
}

/// Order non-empty highlight spans and merge overlapping or touching spans (`match.ts:332-343`).
pub fn merge_spans(spans: &[SessionSearchHighlightSpan]) -> Vec<SessionSearchHighlightSpan> {
    let mut sorted: Vec<SessionSearchHighlightSpan> = spans
        .iter()
        .copied()
        .filter(|s| s.start < s.end)
        .collect();
    sorted.sort_by(|l, r| l.start.cmp(&r.start).then_with(|| l.end.cmp(&r.end)));

    let mut merged: Vec<SessionSearchHighlightSpan> = Vec::with_capacity(sorted.len());
    for span in sorted {
        if let Some(prev) = merged.last_mut() {
            if span.start <= prev.end {
                prev.end = prev.end.max(span.end);
                continue;
            }
        }
        merged.push(span);
    }
    merged
}
