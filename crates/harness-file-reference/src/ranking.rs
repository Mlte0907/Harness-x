//! Candidate visibility filtering, fuzzy scoring, and deterministic ranking.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference-local/src/search.ts:241-297`
//!     (`visibleForGlobalQuery`, `rankCandidates`, `scoreCandidate`, `subsequenceScore`,
//!     `kindRank`, `compareText`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/saturating arithmetic, DoS caps, zero
//!     panics on empty/non-ASCII/oversized inputs)
//! - **Known Differences (`docs/tasks/M2-batch16.yaml`)**:
//!   - `subsequence_score` counts skipped Unicode scalar values (`char`), matching JS UTF-16 code
//!     units for all BMP characters (including ASCII and CJK) and differing by 1 unit per skipped
//!     astral surrogate pair; `rank_candidates` length tie-break likewise uses `chars().count()`.

use std::cmp::Ordering;

use crate::grammar::{MAX_PATH_BYTES, MAX_QUERY_BYTES};
use crate::types::{FileReferenceCandidate, FileReferenceKind};

/// Score tier for an exact basename match (`search.ts:270`).
pub const SCORE_EXACT_BASENAME: u32 = 1_000;
/// Score tier for a basename prefix match (`search.ts:271`).
pub const SCORE_BASENAME_PREFIX: u32 = 900;
/// Score tier for a basename substring match (`search.ts:272`).
pub const SCORE_BASENAME_CONTAINS: u32 = 700;
/// Score tier for a full-path substring match (`search.ts:273`).
pub const SCORE_PATH_CONTAINS: u32 = 500;
/// Base score tier for a subsequence match (`search.ts:275`).
pub const SCORE_SUBSEQUENCE_BASE: u32 = 300;
/// Maximum subsequence bonus before subtracting character gaps (`search.ts:286`).
pub const SCORE_SUBSEQUENCE_MAX_BONUS: u32 = 100;
/// Additional score granted to directory candidates (`search.ts:269`).
pub const SCORE_DIRECTORY_BONUS: u32 = 25;

/// Whether a path is visible to a bare global query (`search.ts:241-244`).
///
/// Paths with any `.`-prefixed segment are hidden unless the query itself starts with `.` or
/// contains `/.`.
pub fn visible_for_global_query(path: &str, query: &str) -> bool {
    if query.starts_with('.') || query.contains("/.") {
        return true;
    }
    !path.split('/').any(|segment| segment.starts_with('.'))
}

/// Score a candidate against `query` across all upstream tiers (`search.ts:264-275`).
///
/// Returns:
/// - `Some(0)` when `query` is empty (and `candidate.path.len() <= MAX_PATH_BYTES`).
/// - `Some(1000/900/700/500 + directory_bonus)` for exact/prefix/contains basename or path matches.
/// - `Some(300 + subsequence_score + directory_bonus)` for a subsequence match.
/// - `None` when no tier matches or when byte caps ([`MAX_PATH_BYTES`], [`MAX_QUERY_BYTES`]) are
///   exceeded.
pub fn score_candidate(candidate: &FileReferenceCandidate, query: &str) -> Option<u32> {
    if candidate.path.len() > MAX_PATH_BYTES || query.len() > MAX_QUERY_BYTES {
        return None;
    }
    if query.is_empty() {
        return Some(0);
    }
    let path = candidate.path.to_lowercase();
    let name = match path.rfind('/') {
        Some(idx) => {
            let start = idx.checked_add(1)?;
            path.get(start..).unwrap_or("")
        }
        None => path.as_str(),
    };
    let needle = query.to_lowercase();
    let directory_bonus = if candidate.kind == FileReferenceKind::Directory {
        SCORE_DIRECTORY_BONUS
    } else {
        0
    };
    if name == needle {
        return SCORE_EXACT_BASENAME.checked_add(directory_bonus);
    }
    if name.starts_with(&needle) {
        return SCORE_BASENAME_PREFIX.checked_add(directory_bonus);
    }
    if name.contains(&needle) {
        return SCORE_BASENAME_CONTAINS.checked_add(directory_bonus);
    }
    if path.contains(&needle) {
        return SCORE_PATH_CONTAINS.checked_add(directory_bonus);
    }
    let sub = subsequence_score(&path, &needle)?;
    SCORE_SUBSEQUENCE_BASE
        .checked_add(sub)
        .and_then(|base| base.checked_add(directory_bonus))
}

/// Subsequence gap score in `0..=100` (`search.ts:277-287`).
///
/// Every character of `query` must appear in order in `target`; returns
/// `100.saturating_sub(total_gap)` or `None` if `query` is not a subsequence (or exceeds DoS
/// byte bounds).
pub fn subsequence_score(target: &str, query: &str) -> Option<u32> {
    if target.len() > MAX_PATH_BYTES || query.len() > MAX_QUERY_BYTES {
        return None;
    }
    let mut target_chars = target.chars();
    let mut gap: u32 = 0;
    for needle_ch in query.chars() {
        let mut skipped: u32 = 0;
        let mut matched = false;
        for target_ch in target_chars.by_ref() {
            if target_ch == needle_ch {
                matched = true;
                break;
            }
            skipped = skipped.saturating_add(1);
        }
        if !matched {
            return None;
        }
        gap = gap.saturating_add(skipped);
    }
    Some(SCORE_SUBSEQUENCE_MAX_BONUS.saturating_sub(gap))
}

const fn kind_rank(kind: FileReferenceKind) -> u8 {
    match kind {
        FileReferenceKind::Directory => 0,
        FileReferenceKind::File => 1,
    }
}

/// Score, filter, deterministically sort, and truncate candidates (`search.ts:246-262`).
///
/// Ordering:
/// 1. `score` descending
/// 2. `Directory` before `File`
/// 3. For non-empty `query`, shorter path length (`chars().count()`) first
/// 4. Lexicographical `path` ascending
pub fn rank_candidates(
    candidates: &[FileReferenceCandidate],
    query: &str,
    limit: usize,
) -> Vec<FileReferenceCandidate> {
    if limit == 0 || query.len() > MAX_QUERY_BYTES || candidates.is_empty() {
        return Vec::new();
    }
    struct RankedPath<'a> {
        candidate: &'a FileReferenceCandidate,
        score: u32,
        char_len: usize,
    }
    let mut ranked: Vec<RankedPath<'_>> = Vec::new();
    for candidate in candidates {
        if let Some(score) = score_candidate(candidate, query) {
            ranked.push(RankedPath {
                candidate,
                score,
                char_len: if query.is_empty() {
                    0
                } else {
                    candidate.path.chars().count()
                },
            });
        }
    }
    let empty_query = query.is_empty();
    ranked.sort_by(|left, right| {
        right
            .score
            .cmp(&left.score)
            .then_with(|| kind_rank(left.candidate.kind).cmp(&kind_rank(right.candidate.kind)))
            .then_with(|| {
                if empty_query {
                    Ordering::Equal
                } else {
                    left.char_len.cmp(&right.char_len)
                }
            })
            .then_with(|| left.candidate.path.cmp(&right.candidate.path))
    });
    let take = ranked.len().min(limit);
    let mut out = Vec::with_capacity(take);
    for entry in ranked.into_iter().take(take) {
        out.push(entry.candidate.clone());
    }
    out
}
