//! `harness-session-search` — Pure-`std` session full-text search seam types, text
//! normalization/folding, substring matching/scoring/excerpts, query planning, and in-memory
//! search index.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-search/session-search/src/types.ts:1-235`
//!     (`SessionSearchField`, `SessionSearchErrorCode`, `SessionSearchNumberRange`,
//!     `SessionSearchScope`, `SessionSearchHighlightSpan`, `SessionSearchMatch`,
//!     `SessionSearchSessionHit`, `SessionSearchQuery`, `SessionSearchWithinQuery`,
//!     `SessionSearchStreamFrame`, `SessionSearchResult`, `SessionSearchWithinResult`,
//!     `SessionSearchOptions`, `SessionSearchCapabilities`)
//!   - `upstream/dsh/packages/session-search/session-search/src/index.ts:30-65`
//!     (`SESSION_SEARCH_FIELDS` canonical display order, `SessionSearchError`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/text.ts:1-196`
//!     (`FoldedText`, `TextFolder`, `cleanText`, `codePointLength`, `isCjk`, `cjkGrams`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/match.ts:1-344`
//!     (`TRIGRAM_LENGTH`, `MAX_TRIGRAMS`, `TRACKED_OCCURRENCES`, `PHRASE_GAP`, `QueryTerm`,
//!     `CompiledQuery`, `compileQuery`, `trigramExpression`, `TextMatch`, `matchText`,
//!     `matchScore`, `buildExcerpt`, `mergeSpans`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/query-plan.ts:1-250`
//!     (`SearchQueryPlanConfig`, `ResolvedSessionSearchQuery`, `ResolvedWithinSearchQuery`,
//!     `resolveSessionSearchQuery`, `resolveWithinSearchQuery`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/extract.ts:47-58`
//!     (`truncateUtf8`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/searcher.ts:27-313`
//!     (`SearchWeights`, cross-session ranking/tie-break, `preferContentExcerpt`, `withinSession`)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/writer.ts:21-175`
//!     (`fieldCode`, `fieldOfCode`, session/doc CRUD, latest title refresh)
//!   - `upstream/dsh/packages/session-search/session-search-sqlite/src/index.ts:171-208,302-406,582-625`
//!     (`Config` defaults & validation, `capabilities`, `stream`, `searchSession`, `close`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic & in-memory index declare zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for fields, error codes, scopes, frames)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `close(self) -> ClosedSessionSearchIndex`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero I/O,
//!     zero clocks/threads)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked arithmetic, UTF-8/UTF-16 boundary safety,
//!     DoS caps, zero panic on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; stored session text redacted from `Debug` and
//!     errors)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch15.yaml`)**:
//!   - SQLite/FTS5/zstd/file persistence/writer lock/live event extraction wiring are deferred
//!     (require third-party dependency decision); this crate provides pure-`std` seam types, text
//!     & match algorithms, query planning, and an in-memory index.
//!   - Pure Rust `std` has no NFC/NFKC or full Unicode case-folding tables; `clean_text` skips NFC
//!     composition and `TextFolder` approximates NFKC+caseFold via per-code-point
//!     `char::to_lowercase()` (preserving substring fold invariance; differing on `ß`/`ς`/NFKC
//!     ligatures).
//!   - Inverted numeric ranges (`from > to`) fail closed with `SESSION_SEARCH_INVALID_FILTER` per
//!     M2-040 acceptance (upstream `query-plan.ts:199-201` treated inverted `createdAt` as an
//!     impossible predicate returning 0 hits).
//!   - Rust reserves the keyword `match`; `SessionSearchSessionHit` names the upstream `match`
//!     field `matched`.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod index;
pub mod matching;
pub mod query_plan;
pub mod text;
pub mod types;

pub use error::{SessionSearchError, SessionSearchErrorCode, SESSION_SEARCH_ERROR_CODES};
pub use index::{
    ClosedSessionSearchIndex, InMemorySearchConfig, InMemorySessionSearchIndex,
    IndexedDocumentInput, SearchWeights, SessionMetadata, DEFAULT_MAX_DOCS, DEFAULT_MAX_DOC_BYTES,
    DEFAULT_MAX_LIMIT, DEFAULT_MAX_SESSIONS, DEFAULT_SEARCH_LIMIT, DEFAULT_SNIPPET_CHARS,
    MAX_ALLOWED_LIMIT, MAX_SNIPPET_CHARS, MIN_SNIPPET_CHARS,
};
pub use matching::{
    build_excerpt, compile_query, match_score, match_text, merge_spans, CompiledQuery, Excerpt,
    QueryTerm, TextMatch, MAX_QUERY_TERMS, MAX_TRIGRAMS, PHRASE_GAP, TRACKED_OCCURRENCES,
    TRIGRAM_LENGTH,
};
pub use query_plan::{
    resolve_session_search_query, resolve_within_search_query, ResolvedSessionSearchQuery,
    ResolvedWithinSearchQuery, SearchQueryPlanConfig, MAX_FILTER_ITEMS, MAX_QUERY_BYTES,
};
pub use text::{
    cjk_grams, clean_text, code_point_length, is_cjk, is_cjk_char, truncate_utf8, FoldedText,
    TextFolder,
};
pub use types::{
    SessionSearchCapabilities, SessionSearchField, SessionSearchHighlightSpan, SessionSearchMatch,
    SessionSearchNumberRange, SessionSearchOptions, SessionSearchProgress,
    SessionSearchProgressCounts, SessionSearchProgressState, SessionSearchQuery,
    SessionSearchResult, SessionSearchScope, SessionSearchSessionHit, SessionSearchStreamFrame,
    SessionSearchWithinQuery, SessionSearchWithinResult, SESSION_SEARCH_FIELDS,
};

/// `harness-session-search` pure logic and in-memory index declare zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use harness_types::SessionId;

    fn make_sid(raw: &str) -> SessionId {
        match SessionId::new(raw) {
            Ok(id) => id,
            Err(_) => {
                assert!(false, "test session id must be valid");
                loop {}
            }
        }
    }

    fn utf16_slice(s: &str, span: SessionSearchHighlightSpan) -> String {
        let units: Vec<u16> = s.encode_utf16().collect();
        let slice = units.get(span.start..span.end).unwrap_or(&[]);
        String::from_utf16_lossy(slice)
    }

    fn sample_meta(
        id: &str,
        title: Option<&str>,
        cwd: Option<&str>,
        created_at: u64,
        origin: Option<&str>,
        parent: Option<&str>,
    ) -> SessionMetadata {
        SessionMetadata {
            session_id: make_sid(id),
            title: title.map(str::to_owned),
            cwd: cwd.map(str::to_owned),
            created_at,
            origin: origin.map(str::to_owned),
            parent_session: parent.map(make_sid),
        }
    }

    // --- Capabilities & Seam Types -------------------------------------------

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn fields_canonical_order_and_codes_match_upstream() {
        let expected = [
            (SessionSearchField::Title, "title", 0u8),
            (SessionSearchField::Prompt, "prompt", 1u8),
            (SessionSearchField::Response, "response", 2u8),
            (SessionSearchField::Thinking, "thinking", 3u8),
            (SessionSearchField::ToolCall, "tool-call", 4u8),
            (SessionSearchField::ToolResult, "tool-result", 5u8),
        ];
        assert_eq!(SESSION_SEARCH_FIELDS.len(), expected.len());
        for (idx, (field, wire, code)) in expected.into_iter().enumerate() {
            assert_eq!(SESSION_SEARCH_FIELDS[idx], field);
            assert_eq!(field.as_str(), wire);
            assert_eq!(field.to_string(), wire);
            assert_eq!(SessionSearchField::parse(wire), Ok(field));
            assert_eq!(field.code(), code);
            assert_eq!(SessionSearchField::from_code(code), Ok(field));
        }
        assert_eq!(
            SessionSearchField::parse("unknown").err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );
        assert_eq!(
            SessionSearchField::from_code(6).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchIndexFailed)
        );
    }

    #[test]
    fn error_codes_closed_ten_values_roundtrip() {
        let all = [
            SessionSearchErrorCode::SessionSearchAborted,
            SessionSearchErrorCode::SessionSearchClosed,
            SessionSearchErrorCode::SessionSearchDisabled,
            SessionSearchErrorCode::SessionSearchIndexFailed,
            SessionSearchErrorCode::SessionSearchInvalidConfig,
            SessionSearchErrorCode::SessionSearchInvalidFilter,
            SessionSearchErrorCode::SessionSearchInvalidLimit,
            SessionSearchErrorCode::SessionSearchInvalidQuery,
            SessionSearchErrorCode::SessionSearchSessionNotFound,
            SessionSearchErrorCode::SessionSearchSourceUnavailable,
        ];
        assert_eq!(SESSION_SEARCH_ERROR_CODES.len(), 10);
        assert_eq!(all.len(), 10);
        for (variant, expected_wire) in all.into_iter().zip(SESSION_SEARCH_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *expected_wire);
            assert_eq!(variant.to_string(), *expected_wire);
            assert_eq!(SessionSearchErrorCode::parse(expected_wire), Some(variant));
        }
        assert_eq!(SessionSearchErrorCode::parse("NOT_A_CODE"), None);
    }

    #[test]
    fn debug_redacts_query_and_stored_session_content() {
        let secret_doc = "TOP_SECRET_SESSION_TEXT_778899";
        let secret_query = "TOP_SECRET_QUERY_TOKEN_445566";
        let q = SessionSearchQuery::new(secret_query);
        let q_dbg = format!("{q:?}");
        assert!(!q_dbg.contains(secret_query));

        let wq = SessionSearchWithinQuery::new(make_sid("s1"), secret_query);
        let wq_dbg = format!("{wq:?}");
        assert!(!wq_dbg.contains(secret_query));

        let doc_in = IndexedDocumentInput {
            session_id: make_sid("s1"),
            field: SessionSearchField::Prompt,
            seq: Some(1),
            time: 100,
            text: secret_doc.to_owned(),
        };
        assert!(!format!("{doc_in:?}").contains(secret_doc));

        let mut idx = InMemorySessionSearchIndex::with_defaults();
        assert!(idx
            .upsert_session(sample_meta("s1", Some("Title"), Some("/ws"), 10, None, None))
            .is_ok());
        assert!(idx.add_document(doc_in).is_ok());
        let idx_dbg = format!("{idx:?}");
        assert!(!idx_dbg.contains(secret_doc));
        let _closed = idx.close();
    }

    // --- Text Normalization, Folding, CJK ------------------------------------

    #[test]
    fn clean_text_replaces_nul_collapses_whitespace_and_trims() {
        assert_eq!(clean_text(""), "");
        assert_eq!(clean_text("   \t\n\r\0  "), "");
        assert_eq!(clean_text("  hello\0world\t\n  foo\u{3000}bar  "), "hello world foo bar");
        assert_eq!(clean_text("a\0\0b"), "a b");
    }

    #[test]
    fn text_folder_handles_ascii_unicode_sigma_and_offsets() {
        let folder = TextFolder::new();
        assert_eq!(folder.fold_text("Hello WORLD 123"), "hello world 123");
        assert!(!folder.folds_beyond_lowercase("Hello ASCII"));

        // Per-code-point folding maps Greek Σ -> σ independently (substring invariant).
        assert!(folder.folds_beyond_lowercase("ΟΔΥΣΣΕΥΣ"));
        assert_eq!(folder.fold_text("ΟΔΥΣΣΕΥΣ"), "οδυσσευσ");
        assert_eq!(folder.fold_code_point('Σ'), "σ");

        // Multi-unit lowercase expansion: Turkish 'İ' (U+0130, 1 UTF-16 unit) -> "i\u{0307}" (2 units)
        // plus astral emoji '🚀' (2 UTF-16 units).
        let src = "Aİ🚀B";
        let folded = folder.fold_with_offsets(src);
        assert_eq!(folded.folded, "ai\u{0307}🚀b");
        assert_eq!(folded.starts.len(), folded.folded.encode_utf16().count() + 1);
        assert_eq!(folded.ends.len(), folded.folded.encode_utf16().count() + 1);
        // 'İ' was at UTF-16 [1, 2); both units of "i\u{0307}" map back to [1, 2).
        assert_eq!(folded.starts[1], 1);
        assert_eq!(folded.ends[1], 2);
        assert_eq!(folded.starts[2], 1);
        assert_eq!(folded.ends[2], 2);
        // '🚀' was at UTF-16 [2, 4); both surrogate units map to [2, 4).
        assert_eq!(folded.starts[3], 2);
        assert_eq!(folded.ends[3], 4);
        assert_eq!(folded.starts[4], 2);
        assert_eq!(folded.ends[4], 4);
        // 'B' was at UTF-16 [4, 5).
        assert_eq!(folded.starts[5], 4);
        assert_eq!(folded.ends[5], 5);
        assert_eq!(folded.starts[6], 5);
        assert_eq!(code_point_length(src), 4);
    }

    #[test]
    fn cjk_detection_bigrams_and_truncate_utf8() {
        assert!(!is_cjk(""));
        assert!(is_cjk("中文"));
        assert!(is_cjk("ひらがなカタカナ한글"));
        assert!(!is_cjk("中文a"));
        assert!(!is_cjk("abc"));

        assert_eq!(cjk_grams(""), "");
        assert_eq!(cjk_grams("ascii only"), "");
        assert_eq!(cjk_grams("字"), "字");
        assert_eq!(cjk_grams("中文检索"), "中文 文检 检索 索");
        assert_eq!(cjk_grams("foo中文bar検索baz"), "中文 文 検索 索");

        // UTF-8 scalar boundary truncation
        let s = "a中文🚀z";
        assert_eq!(truncate_utf8(s, 0), s);
        assert_eq!(truncate_utf8(s, 1), "a");
        assert_eq!(truncate_utf8(s, 3), "a"); // '中' needs 3 bytes (1+3=4 > 3)
        assert_eq!(truncate_utf8(s, 4), "a中");
        assert_eq!(truncate_utf8(s, 7), "a中文");
        assert_eq!(truncate_utf8(s, 10), "a中文"); // '🚀' needs 4 bytes (7+4=11 > 10)
        assert_eq!(truncate_utf8(s, 11), "a中文🚀");
        assert_eq!(truncate_utf8(s, 100), s);
    }

    // --- Matching, Scoring, Trigrams, Excerpts -------------------------------

    #[test]
    fn compile_query_quotes_unclosed_dedup_trigram_cap_and_cjk() {
        let folder = TextFolder::new();
        assert!(compile_query("", &folder).is_none());
        assert!(compile_query("   \"\"   \"   \" ", &folder).is_none());

        // Quoted phrase, unclosed quote, deduplication, empty dropped.
        let compiled = match compile_query("\"hello world\" foo FOO \"\" \"trailing phrase", &folder)
        {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled query");
                return;
            }
        };
        let folded_terms: Vec<&str> = compiled.terms.iter().map(|t| t.folded.as_str()).collect();
        assert_eq!(folded_terms, vec!["hello world", "foo", "trailing phrase"]);
        assert!(compiled.trigrams.is_some());
        assert!(compiled.cjk.is_none());

        // Trigram cap <= MAX_TRIGRAMS (24) even for very long terms or many terms.
        let long_term = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        let long_compiled = match compile_query(long_term, &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled long query");
                return;
            }
        };
        let trigram_expr = long_compiled.trigrams.as_deref().unwrap_or("");
        let trigram_count = trigram_expr.split(" AND ").count();
        assert!(trigram_count >= 1 && trigram_count <= MAX_TRIGRAMS);

        let many_terms = (0..40)
            .map(|i| format!("tok{i:03}xyz"))
            .collect::<Vec<_>>()
            .join(" ");
        let many_compiled = match compile_query(&many_terms, &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled many-term query");
                return;
            }
        };
        let many_count = many_compiled
            .trigrams
            .as_deref()
            .unwrap_or("")
            .split(" AND ")
            .count();
        assert!(many_count <= MAX_TRIGRAMS);

        // Short CJK expression: 1-char gets prefix wildcard, 2-char exact.
        let cjk_compiled = match compile_query("字 检索", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled CJK query");
                return;
            }
        };
        assert!(cjk_compiled.trigrams.is_none());
        assert_eq!(cjk_compiled.cjk.as_deref(), Some("\"字\"* AND \"检索\""));

        // Mixed short Latin + CJK has neither trigrams nor cjk expression.
        let mixed = match compile_query("ab 字", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled mixed query");
                return;
            }
        };
        assert!(mixed.trigrams.is_none());
        assert!(mixed.cjk.is_none());
    }

    #[test]
    fn match_text_and_match_score_parity() {
        let folder = TextFolder::new();
        let compiled = match compile_query("error code", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled query");
                return;
            }
        };

        // Missing term -> None
        assert!(match_text("only error here", &compiled.terms, &folder).is_none());

        // Whole exact match
        let whole_m = match match_text("Error Code", &compiled.terms, &folder) {
            Some(m) => m,
            None => {
                assert!(false, "expected match");
                return;
            }
        };
        assert!(whole_m.whole);
        assert_eq!(whole_m.hits, 2);
        assert_eq!(whole_m.words, vec![2, 2]);
        assert_eq!(whole_m.query, 9);
        assert_eq!(whole_m.run, 9);
        assert_eq!(whole_m.span, 10);
        assert_eq!(whole_m.length, 10);

        // Consecutive terms separated by punctuation within PHRASE_GAP (3)
        let punct_m = match match_text("fatal error: code 42", &compiled.terms, &folder) {
            Some(m) => m,
            None => {
                assert!(false, "expected match");
                return;
            }
        };
        assert!(!punct_m.whole);
        assert_eq!(punct_m.run, 9);
        assert_eq!(punct_m.span, 11); // "error: code" = 11 UTF-16 units

        // Substring match inside longer words gets words = [0, 0] and scores much lower
        let sub_m = match match_text("xerrorx far away xcodex", &compiled.terms, &folder) {
            Some(m) => m,
            None => {
                assert!(false, "expected match");
                return;
            }
        };
        assert_eq!(sub_m.words, vec![0, 0]);
        assert!(match_score(&whole_m) > match_score(&punct_m));
        assert!(match_score(&punct_m) > match_score(&sub_m));

        // Exact formula verification against match.ts:258-266
        let expected_score = {
            let occ = 1.0 + (2.0_f64).ln();
            let words = 2.0_f64;
            let phrase = 9.0_f64 / 9.0_f64;
            let near = (9.0_f64 / 10.0_f64).min(1.0);
            let cohesion = 1.0 + 2.0 * phrase * phrase + 0.5 * near;
            let exactness = 2.0 * (1.0 + 1.5 * words);
            occ * exactness * cohesion / (1.0 + (10.0_f64 / 1000.0).ln_1p() * (1.0 - 0.5 * phrase))
        };
        assert!((match_score(&whole_m) - expected_score).abs() < 1e-12);

        // Degenerate zero-valued TextMatch never produces NaN/Inf
        let zero = TextMatch {
            hits: 0,
            whole: false,
            words: vec![],
            run: 0,
            span: 0,
            query: 0,
            length: 0,
        };
        assert_eq!(match_score(&zero), 0.0);
    }

    #[test]
    fn build_excerpt_ellipsis_merging_utf16_and_tiny_max_chars_never_panic() {
        let folder = TextFolder::new();

        // Empty text and zero max_chars
        let empty = build_excerpt("", &[], 16, &folder);
        assert_eq!(empty.snippet, "");
        assert!(empty.highlights.is_empty());

        let compiled = match compile_query("needle", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled query");
                return;
            }
        };

        // Long text with match in middle: both ellipses count toward max_chars bound.
        let long = format!("{} NEEDLE {}", "a".repeat(50), "b".repeat(50));
        let ex = build_excerpt(&long, &compiled.terms, 20, &folder);
        assert!(code_point_length(&ex.snippet) <= 20);
        assert!(ex.snippet.starts_with('…'));
        assert!(ex.snippet.ends_with('…'));
        assert_eq!(ex.highlights.len(), 1);
        assert_eq!(utf16_slice(&ex.snippet, ex.highlights[0]), "NEEDLE");

        // Overlapping / touching highlights merge cleanly
        let touch_compiled = match compile_query("ab bc", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled query");
                return;
            }
        };
        let touch_ex = build_excerpt("xxabcxx", &touch_compiled.terms, 20, &folder);
        assert_eq!(
            touch_ex.highlights,
            vec![SessionSearchHighlightSpan { start: 2, end: 5 }]
        );
        assert_eq!(utf16_slice(&touch_ex.snippet, touch_ex.highlights[0]), "abc");

        // UTF-16 highlight accuracy with astral emoji (2 UTF-16 units) + CJK + Turkish 'İ'
        let utf16_text = "🚀中文İ目标🚀";
        let cjk_q = match compile_query("目标", &folder) {
            Some(c) => c,
            None => {
                assert!(false, "expected compiled query");
                return;
            }
        };
        let u16_ex = build_excerpt(utf16_text, &cjk_q.terms, 32, &folder);
        assert_eq!(u16_ex.highlights.len(), 1);
        // 🚀(2) + 中(1) + 文(1) + İ(1) = 5; 目标 = 2 -> [5, 7)
        assert_eq!(
            u16_ex.highlights[0],
            SessionSearchHighlightSpan { start: 5, end: 7 }
        );
        assert_eq!(utf16_slice(&u16_ex.snippet, u16_ex.highlights[0]), "目标");

        // Extreme tiny max_chars (0..=5) on ASCII, CJK, and emoji never panic and respect bound.
        for sample in [long.as_str(), utf16_text, "🚀".repeat(20).as_str()] {
            for max_chars in 0..=5 {
                let res = build_excerpt(sample, &compiled.terms, max_chars, &folder);
                assert!(
                    code_point_length(&res.snippet) <= max_chars,
                    "snippet exceeded max_chars={max_chars}"
                );
                let snip_u16_len = res.snippet.encode_utf16().count();
                for h in &res.highlights {
                    assert!(h.start < h.end && h.end <= snip_u16_len);
                }
            }
        }
    }

    // --- Query Validation & Config Errors ------------------------------------

    #[test]
    fn validation_fails_closed_with_exact_error_codes() {
        let idx = InMemorySessionSearchIndex::with_defaults();

        // Empty / whitespace query
        assert_eq!(
            idx.search(&SessionSearchQuery::new(""), None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidQuery)
        );
        assert_eq!(
            idx.search(&SessionSearchQuery::new("   \t\n "), None)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidQuery)
        );
        // NUL in query
        assert_eq!(
            idx.search(&SessionSearchQuery::new("bad\0query"), None)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidQuery)
        );
        // Oversized query (> MAX_QUERY_BYTES) rejected without echoing secret
        let secret = "SECRET_OVERSIZE_QUERY_MARKER";
        let huge = format!("{secret}{}", "x".repeat(MAX_QUERY_BYTES));
        let err = match idx.search(&SessionSearchQuery::new(huge), None) {
            Err(e) => e,
            Ok(_) => {
                assert!(false, "expected oversize query error");
                return;
            }
        };
        assert_eq!(err.code, SessionSearchErrorCode::SessionSearchInvalidQuery);
        assert!(!err.to_string().contains(secret));

        // Empty fields list rejected
        let mut q = SessionSearchQuery::new("ok");
        q.fields = Some(Vec::new());
        assert_eq!(
            idx.search(&q, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );

        // Illegal limit (0 and > max_limit)
        let mut q = SessionSearchQuery::new("ok");
        q.limit = Some(0);
        assert_eq!(
            idx.search(&q, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidLimit)
        );
        q.limit = Some(DEFAULT_MAX_LIMIT + 1);
        assert_eq!(
            idx.search(&q, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidLimit)
        );

        // Inverted ranges rejected fail-closed
        let inverted = SessionSearchNumberRange::new(Some(200), Some(100));
        let mut q1 = SessionSearchQuery::new("ok");
        q1.created_at = Some(inverted);
        assert_eq!(
            idx.search(&q1, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );
        let mut q2 = SessionSearchQuery::new("ok");
        q2.event_time = Some(inverted);
        assert_eq!(
            idx.search(&q2, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );
        let mut q3 = SessionSearchQuery::new("ok");
        q3.event_seq = Some(inverted);
        assert_eq!(
            idx.search(&q3, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );

        // Single-session inverted ranges and unknown session
        let mut wq = SessionSearchWithinQuery::new(make_sid("missing"), "ok");
        wq.seq = Some(inverted);
        assert_eq!(
            idx.search_session(&wq, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );
        wq.seq = None;
        wq.time = Some(inverted);
        assert_eq!(
            idx.search_session(&wq, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidFilter)
        );
        wq.time = None;
        assert_eq!(
            idx.search_session(&wq, None).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchSessionNotFound)
        );

        // Aborted options
        let opts = SessionSearchOptions {
            aborted: true,
            ..SessionSearchOptions::default()
        };
        assert_eq!(
            idx.search(&SessionSearchQuery::new("ok"), Some(&opts))
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchAborted)
        );

        // Invalid config checks
        let mut bad_cfg = InMemorySearchConfig::default();
        bad_cfg.default_fields = vec![SessionSearchField::ToolResult]; // not indexed by default
        assert_eq!(
            InMemorySessionSearchIndex::new(bad_cfg).err().map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidConfig)
        );
        let mut bad_weights = InMemorySearchConfig::default();
        bad_weights.weights.title = f64::NAN;
        assert_eq!(
            InMemorySessionSearchIndex::new(bad_weights)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchInvalidConfig)
        );

        let _closed = idx.close();
    }

    // --- In-Memory Index: CRUD, Cross-Session, Within-Session, Close ---------

    #[test]
    fn in_memory_index_cross_session_filters_ranking_pagination_and_prefer_content() {
        let mut idx = InMemorySessionSearchIndex::with_defaults();

        // Empty index returns empty result with complete=true, has_more=false
        let empty_res = match idx.search(&SessionSearchQuery::new("rust"), None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "search on empty index should succeed");
                return;
            }
        };
        assert!(empty_res.items.is_empty());
        assert!(!empty_res.has_more);
        assert!(empty_res.complete);

        // Register 3 sessions with distinct metadata
        assert!(idx
            .upsert_session(sample_meta(
                "s1",
                Some("Initial"),
                Some("/repo/a"),
                1000,
                None,
                None
            ))
            .is_ok());
        assert!(idx
            .upsert_session(sample_meta(
                "s2",
                Some("Worker"),
                Some("/repo/b"),
                2000,
                Some("subagent"),
                Some("s1")
            ))
            .is_ok());
        assert!(idx
            .upsert_session(sample_meta(
                "s3",
                Some("NoCwd"),
                None,
                3000,
                Some("cron"),
                None
            ))
            .is_ok());

        // s1 has both a title match (weight 4.0) and a prompt match (weight 3.0)
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s1"),
                field: SessionSearchField::Title,
                seq: Some(1),
                time: 1010,
                text: "Rust Compiler Fix".to_owned(),
            })
            .is_ok());
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s1"),
                field: SessionSearchField::Prompt,
                seq: Some(2),
                time: 1020,
                text: "Please investigate the rust compiler error in main.rs".to_owned(),
            })
            .is_ok());
        // s2 has a response match (weight 2.0)
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s2"),
                field: SessionSearchField::Response,
                seq: Some(5),
                time: 2050,
                text: "Fixed the rust compiler warning cleanly".to_owned(),
            })
            .is_ok());
        // s3 has a thinking match (weight 1.0)
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s3"),
                field: SessionSearchField::Thinking,
                seq: Some(9),
                time: 3090,
                text: "Checking rust compiler flags".to_owned(),
            })
            .is_ok());

        // Global search ranks s1 > s2 > s3 by weighted score; limit=2 sets has_more=true
        let mut q = SessionSearchQuery::new("rust compiler");
        q.limit = Some(2);
        let res = match idx.search(&q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "global search should succeed");
                return;
            }
        };
        assert_eq!(res.items.len(), 2);
        assert!(res.has_more);
        assert!(res.complete);
        assert_eq!(res.items[0].session_id.as_str(), "s1");
        assert_eq!(res.items[0].title.as_deref(), Some("Rust Compiler Fix"));
        assert_eq!(res.items[0].matched.field, SessionSearchField::Title);
        assert_eq!(res.items[1].session_id.as_str(), "s2");

        // prefer_content_excerpt keeps s1 ranked #1 (title rank) but shows prompt excerpt!
        let pref_opts = SessionSearchOptions {
            prefer_content_excerpt: true,
            ..SessionSearchOptions::default()
        };
        let pref_res = match idx.search(&q, Some(&pref_opts)) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "prefer_content search should succeed");
                return;
            }
        };
        assert_eq!(pref_res.items[0].session_id.as_str(), "s1");
        assert_eq!(pref_res.items[0].matched.field, SessionSearchField::Prompt);
        assert!(pref_res.items[0].matched.snippet.contains("main.rs"));

        // Workspace scope filter
        let mut ws_q = SessionSearchQuery::new("rust compiler");
        ws_q.scope = Some(SessionSearchScope::Workspace {
            paths: vec!["/repo/b".to_owned()],
        });
        let ws_res = match idx.search(&ws_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "workspace search should succeed");
                return;
            }
        };
        assert_eq!(ws_res.items.len(), 1);
        assert_eq!(ws_res.items[0].session_id.as_str(), "s2");

        // Empty workspace paths matches nothing
        ws_q.scope = Some(SessionSearchScope::Workspace { paths: vec![] });
        let empty_ws = match idx.search(&ws_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "empty workspace search should succeed");
                return;
            }
        };
        assert!(empty_ws.items.is_empty());

        // require_cwd excludes s3
        let mut cwd_q = SessionSearchQuery::new("rust compiler");
        cwd_q.require_cwd = true;
        let cwd_res = match idx.search(&cwd_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "require_cwd search should succeed");
                return;
            }
        };
        assert_eq!(cwd_res.items.len(), 2);

        // include_session_ids + exclude_session_ids
        let mut inc_q = SessionSearchQuery::new("rust compiler");
        inc_q.include_session_ids = Some(vec![make_sid("s1"), make_sid("s3")]);
        inc_q.exclude_session_ids = Some(vec![make_sid("s1")]);
        let inc_res = match idx.search(&inc_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "include/exclude search should succeed");
                return;
            }
        };
        assert_eq!(inc_res.items.len(), 1);
        assert_eq!(inc_res.items[0].session_id.as_str(), "s3");

        // origins (None matches s1) and parent_sessions (Some(s1) matches s2)
        let mut orig_q = SessionSearchQuery::new("rust compiler");
        orig_q.origins = Some(vec![None]);
        let orig_res = match idx.search(&orig_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "origin search should succeed");
                return;
            }
        };
        assert_eq!(orig_res.items.len(), 1);
        assert_eq!(orig_res.items[0].session_id.as_str(), "s1");

        let mut par_q = SessionSearchQuery::new("rust compiler");
        par_q.parent_sessions = Some(vec![Some(make_sid("s1"))]);
        let par_res = match idx.search(&par_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "parent_sessions search should succeed");
                return;
            }
        };
        assert_eq!(par_res.items.len(), 1);
        assert_eq!(par_res.items[0].session_id.as_str(), "s2");

        // created_at, event_time, event_seq ranges
        let mut rng_q = SessionSearchQuery::new("rust compiler");
        rng_q.created_at = Some(SessionSearchNumberRange::new(Some(1500), Some(2500)));
        rng_q.event_time = Some(SessionSearchNumberRange::new(Some(2000), Some(2100)));
        rng_q.event_seq = Some(SessionSearchNumberRange::new(Some(4), Some(6)));
        let rng_res = match idx.search(&rng_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "range search should succeed");
                return;
            }
        };
        assert_eq!(rng_res.items.len(), 1);
        assert_eq!(rng_res.items[0].session_id.as_str(), "s2");

        // Unindexed field only -> 0 hits without error (types.ts:103-105)
        let mut unidx_q = SessionSearchQuery::new("rust compiler");
        unidx_q.fields = Some(vec![SessionSearchField::ToolResult]);
        let unidx_res = match idx.search(&unidx_q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "unindexed field search should succeed");
                return;
            }
        };
        assert!(unidx_res.items.is_empty());

        // Stream frames: Matches + Done
        let frames = match idx.stream(&SessionSearchQuery::new("rust compiler"), None) {
            Ok(f) => f,
            Err(_) => {
                assert!(false, "stream should succeed");
                return;
            }
        };
        assert_eq!(frames.len(), 2);
        assert!(matches!(frames[0], SessionSearchStreamFrame::Matches { .. }));
        assert!(matches!(
            frames[1],
            SessionSearchStreamFrame::Done {
                has_more: false,
                complete: true,
                progress: None
            }
        ));

        let _closed = idx.close();
    }

    #[test]
    fn within_session_crud_close_typestate_and_capacity_bounds() {
        let mut cfg = InMemorySearchConfig::default();
        cfg.max_sessions = 2;
        cfg.max_docs = 4;
        cfg.max_doc_bytes = 64;

        let mut idx = match InMemorySessionSearchIndex::new(cfg) {
            Ok(i) => i,
            Err(_) => {
                assert!(false, "valid config must succeed");
                return;
            }
        };
        assert!(idx.capabilities().enabled);

        assert!(idx
            .upsert_session(sample_meta("s1", None, Some("/ws/1"), 100, None, None))
            .is_ok());
        assert!(idx
            .upsert_session(sample_meta("s2", None, Some("/ws/2"), 200, None, None))
            .is_ok());
        // Session cap exceeded
        assert_eq!(
            idx.upsert_session(sample_meta("s3", None, None, 300, None, None))
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchIndexFailed)
        );
        // Oversize doc rejected
        assert_eq!(
            idx.add_document(IndexedDocumentInput {
                session_id: make_sid("s1"),
                field: SessionSearchField::Prompt,
                seq: Some(1),
                time: 101,
                text: "x".repeat(65),
            })
            .err()
            .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchIndexFailed)
        );

        let d1 = match idx.add_document(IndexedDocumentInput {
            session_id: make_sid("s1"),
            field: SessionSearchField::Title,
            seq: Some(1),
            time: 101,
            text: "Deploy Alpha".to_owned(),
        }) {
            Ok(Some(id)) => id,
            _ => {
                assert!(false, "expected doc_id");
                return;
            }
        };
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s1"),
                field: SessionSearchField::Prompt,
                seq: Some(2),
                time: 102,
                text: "deploy alpha service now".to_owned(),
            })
            .is_ok());
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("s1"),
                field: SessionSearchField::Response,
                seq: Some(3),
                time: 103,
                text: "alpha deploy finished".to_owned(),
            })
            .is_ok());

        // Single-session search with limit=2 -> has_more=true
        let mut wq = SessionSearchWithinQuery::new(make_sid("s1"), "alpha");
        wq.limit = Some(2);
        let wres = match idx.search_session(&wq, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "within search should succeed");
                return;
            }
        };
        assert_eq!(wres.cwd.as_deref(), Some("/ws/1"));
        assert_eq!(wres.items.len(), 2);
        assert!(wres.has_more);
        assert!(wres.complete);
        assert_eq!(wres.items[0].field, SessionSearchField::Title);

        // Remove single doc and range
        assert!(idx.remove_document(d1));
        assert!(!idx.remove_document(d1));
        assert_eq!(idx.remove_documents_in_seq_range(&make_sid("s1"), 2, Some(3)), 1);
        assert_eq!(idx.document_count(), 1);

        // Remove session cleans up remaining docs
        assert!(idx.remove_session(&make_sid("s1")));
        assert_eq!(idx.document_count(), 0);
        assert_eq!(idx.session_count(), 1);

        // Explicit close(self) -> ClosedSessionSearchIndex rejects all queries with SESSION_SEARCH_CLOSED
        let mut closed = idx.close();
        assert!(!closed.capabilities().enabled);
        assert_eq!(
            closed.search(&SessionSearchQuery::new("alpha"), None)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchClosed)
        );
        assert_eq!(
            closed.stream(&SessionSearchQuery::new("alpha"), None)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchClosed)
        );
        assert_eq!(
            closed
                .search_session(&SessionSearchWithinQuery::new(make_sid("s2"), "alpha"), None)
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchClosed)
        );
        assert_eq!(
            closed
                .upsert_session(sample_meta("s4", None, None, 0, None, None))
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchClosed)
        );
        assert_eq!(
            closed
                .add_document(IndexedDocumentInput {
                    session_id: make_sid("s2"),
                    field: SessionSearchField::Prompt,
                    seq: Some(1),
                    time: 1,
                    text: "hi".to_owned(),
                })
                .err()
                .map(|e| e.code),
            Some(SessionSearchErrorCode::SessionSearchClosed)
        );
    }

    #[test]
    fn u64_max_timestamps_and_cjk_search_roundtrip() {
        let mut idx = InMemorySessionSearchIndex::with_defaults();
        assert!(idx
            .upsert_session(sample_meta(
                "cjk-1",
                Some("中文会话标题"),
                Some("/工作区/项目"),
                u64::MAX,
                None,
                None
            ))
            .is_ok());
        assert!(idx
            .add_document(IndexedDocumentInput {
                session_id: make_sid("cjk-1"),
                field: SessionSearchField::Prompt,
                seq: Some(u64::MAX),
                time: u64::MAX,
                text: "请帮我实现全文检索功能并支持🚀表情".to_owned(),
            })
            .is_ok());

        let mut q = SessionSearchQuery::new("全文检索");
        q.created_at = Some(SessionSearchNumberRange::new(Some(u64::MAX), Some(u64::MAX)));
        q.event_time = Some(SessionSearchNumberRange::new(Some(u64::MAX), Some(u64::MAX)));
        q.event_seq = Some(SessionSearchNumberRange::new(Some(u64::MAX), Some(u64::MAX)));
        let res = match idx.search(&q, None) {
            Ok(r) => r,
            Err(_) => {
                assert!(false, "CJK u64::MAX search should succeed");
                return;
            }
        };
        assert_eq!(res.items.len(), 1);
        assert_eq!(res.items[0].matched.highlights.len(), 1);
        assert_eq!(
            utf16_slice(&res.items[0].matched.snippet, res.items[0].matched.highlights[0]),
            "全文检索"
        );
        let _closed = idx.close();
    }
}
