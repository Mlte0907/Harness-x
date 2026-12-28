//! `harness-file-reference` — Pure-`std` `@file` reference seam types, token grammar, search
//! configuration, fuzzy ranking, and caller-injected in-memory workspace search index.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference/src/types.ts:1-23`
//!     (`ActiveAtToken`, `FileReferenceCandidate`, `'file' | 'directory'`)
//!   - `upstream/dsh/packages/context/file-reference/src/index.ts:15-16`
//!     (`FILE_REFERENCE_PROMPT`)
//!   - `upstream/dsh/packages/context/file-reference/src/grammar.ts:1-45`
//!     (`activeAtToken`, `formatFileMention`)
//!   - `upstream/dsh/packages/context/file-reference-local/src/search.ts:17-61,86-297`
//!     (`DEFAULT_FILE_SEARCH_MAX_RESULTS`, `DEFAULT_FILE_SEARCH_MAX_ENTRIES`,
//!     `DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES`, `FileSearchConfig`, `WorkspaceFileSearch`,
//!     `visibleForGlobalQuery`, `rankCandidates`, `scoreCandidate`, `subsequenceScore`)
//!   - `upstream/dsh/packages/context/file-reference-local/src/index.ts:48-52,174-179,213-225`
//!     (`FILE_REFERENCE_HOST_UNAVAILABLE`, `validateConfig`)
//!   - `upstream/dsh/packages/context/file-reference-local/src/list-workspace-entries.ts:69-141`
//!     (`maxEntries` cap, `excludedDirectories` filtering, non-recursive directory listing,
//!     `hidden` dotfile filtering, root containment)
//!   - `upstream/dsh/packages/context/file-reference-local/tests/search.spec.ts:79-366`
//!     (grammar, ranking, directory listing, exclusion, disposal test cases)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic and in-memory index declare zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `FileReferenceKind`,
//!     `FileReferenceErrorCode`)
//!   - `upstream/blood-guide/ownership.txt:39-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]` +
//!     consuming `close(self) -> ClosedWorkspaceFileSearch`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     filesystem/network/process/env I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked/saturating arithmetic, UTF-8 boundary
//!     safety, DoS byte/depth caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; raw paths/queries redacted from `Debug` and
//!     errors)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch16.yaml`)**:
//!   - Real filesystem traversal (`list-workspace-entries`), execution-host reads, async cache /
//!     background refresh, and `AbortSignal` live wiring are deferred to the host-wiring batch;
//!     this crate provides synchronous pure logic and a caller-injected in-memory index where
//!     `invalidate()` tracks a monotonic counter.
//!   - JS UTF-16 string slicing vs Rust UTF-8/`char` indexing: `active_at_token` interprets
//!     `cursor_col` as a Unicode scalar (`char`) column clamped safely to the line (never panics
//!     on out-of-range or non-boundary indices). `subsequence_score` and `rank_candidates` length
//!     tie-break likewise count Unicode scalar values (`char`), matching JS UTF-16 for all BMP
//!     characters (ASCII and CJK) and differing by 1 unit per astral surrogate pair.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod config;
pub mod error;
pub mod grammar;
pub mod index;
pub mod ranking;
pub mod types;

pub use config::{
    FileSearchConfig, DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES, DEFAULT_FILE_SEARCH_MAX_ENTRIES,
    DEFAULT_FILE_SEARCH_MAX_RESULTS, JS_MAX_SAFE_INTEGER, MAX_EXCLUDED_DIRECTORIES,
    MAX_EXCLUDED_NAME_BYTES,
};
pub use error::{FileReferenceError, FileReferenceErrorCode, FILE_REFERENCE_ERROR_CODES};
pub use grammar::{
    active_at_token, format_file_mention, MAX_LINE_BYTES, MAX_PATH_BYTES, MAX_QUERY_BYTES,
};
pub use index::{ClosedWorkspaceFileSearch, InMemoryWorkspaceFileSearch, MAX_PATH_DEPTH};
pub use ranking::{
    rank_candidates, score_candidate, subsequence_score, visible_for_global_query,
    SCORE_BASENAME_CONTAINS, SCORE_BASENAME_PREFIX, SCORE_DIRECTORY_BONUS, SCORE_EXACT_BASENAME,
    SCORE_PATH_CONTAINS, SCORE_SUBSEQUENCE_BASE, SCORE_SUBSEQUENCE_MAX_BONUS,
};
pub use types::{
    ActiveAtToken, FileReferenceCandidate, FileReferenceKind, FILE_REFERENCE_PROMPT,
};

/// `harness-file-reference` pure logic and in-memory index declare zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_workspace_entries() -> Vec<FileReferenceCandidate> {
        vec![
            FileReferenceCandidate::directory(".hidden"),
            FileReferenceCandidate::file("README.md"),
            FileReferenceCandidate::directory("docs"),
            FileReferenceCandidate::directory("src"),
            FileReferenceCandidate::directory("node_modules"),
            FileReferenceCandidate::directory("node_modules/ignored-package"),
            FileReferenceCandidate::file("node_modules/ignored-package/index.js"),
            FileReferenceCandidate::file(".hidden/secret.txt"),
            FileReferenceCandidate::file("docs/design notes.md"),
            FileReferenceCandidate::file("src/terminal-view.ts"),
            FileReferenceCandidate::file("src/tui.spec.ts"),
        ]
    }

    // --- Capabilities, Seam Types, Prompt Constant ---------------------------

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn prompt_constant_and_seam_types_match_upstream_verbatim() {
        assert_eq!(
            FILE_REFERENCE_PROMPT,
            "Tokens prefixed with @ are paths the user explicitly referenced. Relative paths resolve from the workspace root; absolute paths identify files or directories on the host. A trailing slash marks a directory: list it when its contents matter. Anything else is a file: use the read tool when its contents are needed, and do not claim to have inspected it before reading. @\"...\" quotes a path containing spaces."
        );
        assert_eq!(FileReferenceKind::File.as_str(), "file");
        assert_eq!(FileReferenceKind::Directory.as_str(), "directory");
        assert_eq!(FileReferenceKind::File.to_string(), "file");
        assert_eq!(FileReferenceKind::Directory.to_string(), "directory");
        assert_eq!(
            FileReferenceKind::parse("file"),
            Some(FileReferenceKind::File)
        );
        assert_eq!(
            FileReferenceKind::parse("directory"),
            Some(FileReferenceKind::Directory)
        );
        assert_eq!(FileReferenceKind::parse("symlink"), None);
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let all = [
            FileReferenceErrorCode::FileReferenceInvalidConfig,
            FileReferenceErrorCode::FileReferenceHostUnavailable,
            FileReferenceErrorCode::FileReferenceInvalidInput,
        ];
        assert_eq!(FILE_REFERENCE_ERROR_CODES.len(), all.len());
        for (variant, wire) in all.into_iter().zip(FILE_REFERENCE_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(FileReferenceErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(FileReferenceErrorCode::parse("UNKNOWN"), None);
    }

    // --- Grammar: active_at_token & format_file_mention ----------------------

    #[test]
    fn active_at_token_matches_upstream_search_spec() {
        // Exact cases from search.spec.ts:80-88
        assert_eq!(
            active_at_token("@src/tu", 7),
            Some(ActiveAtToken {
                prefix: "@src/tu".to_owned(),
                query: "src/tu".to_owned(),
                quoted: false,
            })
        );
        assert_eq!(
            active_at_token("read @\"docs/design n", 20),
            Some(ActiveAtToken {
                prefix: "@\"docs/design n".to_owned(),
                query: "docs/design n".to_owned(),
                quoted: true,
            })
        );
        assert_eq!(active_at_token("mail a@b.test", 13), None);
        assert_eq!(active_at_token("done @src/x\" next", 17), None);

        // Additional boundary cases: start of line, after whitespace, bare @ and @", unclosed quote
        assert_eq!(
            active_at_token("@", 1),
            Some(ActiveAtToken {
                prefix: "@".to_owned(),
                query: String::new(),
                quoted: false,
            })
        );
        assert_eq!(
            active_at_token("@\"", 2),
            Some(ActiveAtToken {
                prefix: "@\"".to_owned(),
                query: String::new(),
                quoted: true,
            })
        );
        assert_eq!(
            active_at_token("open @\"dir with spaces/file @inner", 99),
            Some(ActiveAtToken {
                prefix: "@\"dir with spaces/file @inner".to_owned(),
                query: "dir with spaces/file @inner".to_owned(),
                quoted: true,
            })
        );
        // Non-whitespace before @" is not a trigger
        assert_eq!(active_at_token("foo@\"bar", 8), None);
        // Closed quoted path with space inside is not active
        assert_eq!(active_at_token("@\"docs/a b\"", 11), None);
        // Trailing whitespace terminates plain @ token
        assert_eq!(active_at_token("@src/a ", 7), None);
        // Cursor at column 0 never triggers
        assert_eq!(active_at_token("@src/a", 0), None);
        // Cursor mid-line slices cleanly
        assert_eq!(
            active_at_token("see @src/lib.rs later", 15),
            Some(ActiveAtToken {
                prefix: "@src/lib.rs".to_owned(),
                query: "src/lib.rs".to_owned(),
                quoted: false,
            })
        );
        // Tab and CJK full-width space trigger @
        assert_eq!(
            active_at_token("\t@src/a", 7),
            Some(ActiveAtToken {
                prefix: "@src/a".to_owned(),
                query: "src/a".to_owned(),
                quoted: false,
            })
        );
        assert_eq!(
            active_at_token("\u{3000}@文档/说明.md", 10),
            Some(ActiveAtToken {
                prefix: "@文档/说明.md".to_owned(),
                query: "文档/说明.md".to_owned(),
                quoted: false,
            })
        );
    }

    #[test]
    fn active_at_token_cursor_bounds_and_non_ascii_never_panic() {
        let samples = [
            "",
            "@",
            "@\"",
            "中文 @\"文档/设计 笔记.md\" 后面",
            "🚀🎉 @emoji/🚀file.rs",
            "a@b.c @x",
        ];
        for line in samples {
            for col in 0..=line.len().saturating_add(4) {
                let _ = active_at_token(line, col);
            }
            let _ = active_at_token(line, usize::MAX);
        }

        // Verify char column semantics on multi-byte CJK line:
        // chars: '看'(0) ' '(1) '@'(2) '文'(3) '档'(4) ' '(5) '后'(6)
        let line = "看 @文档 后";
        assert_eq!(
            active_at_token(line, 5),
            Some(ActiveAtToken {
                prefix: "@文档".to_owned(),
                query: "文档".to_owned(),
                quoted: false,
            })
        );
        assert_eq!(active_at_token(line, 6), None);
        // Oversized line and oversized query return None cleanly without panic.
        let huge_line = format!("@{}", "a".repeat(MAX_LINE_BYTES + 1));
        assert_eq!(active_at_token(&huge_line, usize::MAX), None);
        let huge_query = format!("@{}", "a".repeat(MAX_QUERY_BYTES + 1));
        assert_eq!(active_at_token(&huge_query, usize::MAX), None);
    }

    #[test]
    fn format_file_mention_matches_upstream_search_spec() {
        // Exact cases from search.spec.ts:91-102
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("src/index.ts"), false),
            Some("@src/index.ts".to_owned())
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::directory("src"), false),
            Some("@src/".to_owned())
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("docs/design notes.md"), false),
            Some("@\"docs/design notes.md\"".to_owned())
        );
        assert_eq!(
            format_file_mention(
                &FileReferenceCandidate::directory("docs/design notes"),
                false
            ),
            Some("@\"docs/design notes/".to_owned())
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("README.md"), true),
            Some("@\"README.md\"".to_owned())
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::directory("src"), true),
            Some("@\"src/".to_owned())
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\nname"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad \"name\".md"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\"name.md"), false),
            None
        );

        // Control chars (C0, DEL 0x7f, C1 0x80..=0x9f) rejected; Unicode whitespace quoted.
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\0name"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\x1fname"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\x7fname"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\u{0085}name"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("bad\u{009f}name"), false),
            None
        );
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file("文档\u{3000}笔记.md"), false),
            Some("@\"文档\u{3000}笔记.md\"".to_owned())
        );
        // Oversized path rejected
        let huge_path = "a".repeat(MAX_PATH_BYTES + 1);
        assert_eq!(
            format_file_mention(&FileReferenceCandidate::file(huge_path), false),
            None
        );
    }

    // --- Config Defaults & Fail-Closed Validation ----------------------------

    #[test]
    fn config_defaults_match_upstream_exact_order_and_limits() {
        assert_eq!(DEFAULT_FILE_SEARCH_MAX_RESULTS, 20);
        assert_eq!(DEFAULT_FILE_SEARCH_MAX_ENTRIES, 50_000);
        assert_eq!(
            DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES,
            [
                ".git",
                "node_modules",
                "dist",
                "build",
                "out",
                "coverage",
                "target",
                ".next",
                ".nuxt",
                ".turbo",
                ".venv",
                "__pycache__",
                ".pytest_cache",
                ".mypy_cache",
                ".gradle",
            ]
        );
        assert!(!DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES.contains(&"lib"));
        let cfg = FileSearchConfig::default();
        assert_eq!(cfg.max_results, 20);
        assert_eq!(cfg.max_entries, 50_000);
        assert_eq!(cfg.excluded_directories.len(), 15);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_validation_fails_closed_with_structured_errors() {
        let mut cfg = FileSearchConfig::default();
        cfg.max_results = 0;
        let err = match cfg.validate() {
            Err(e) => e,
            Ok(()) => {
                assert!(false, "max_results=0 must fail");
                return;
            }
        };
        assert_eq!(err.code, FileReferenceErrorCode::FileReferenceInvalidConfig);

        let mut cfg = FileSearchConfig::default();
        cfg.max_entries = 0;
        assert_eq!(
            cfg.validate().err().map(|e| e.code),
            Some(FileReferenceErrorCode::FileReferenceInvalidConfig)
        );

        // Exceeding JS Number.MAX_SAFE_INTEGER rejected on 64-bit platforms
        if usize::BITS >= 64 {
            let mut cfg = FileSearchConfig::default();
            cfg.max_results = (JS_MAX_SAFE_INTEGER as usize).saturating_add(1);
            assert_eq!(
                cfg.validate().err().map(|e| e.code),
                Some(FileReferenceErrorCode::FileReferenceInvalidConfig)
            );
            let mut cfg = FileSearchConfig::default();
            cfg.max_entries = usize::MAX;
            assert_eq!(
                cfg.validate().err().map(|e| e.code),
                Some(FileReferenceErrorCode::FileReferenceInvalidConfig)
            );
        }

        // Empty / slash / backslash / NUL excluded directory basenames rejected without echoing raw path
        for bad in ["", "nested/name", "win\\name", "secret_dir\0bad"] {
            let mut cfg = FileSearchConfig::default();
            cfg.excluded_directories = vec![bad.to_owned()];
            let err = match cfg.validate() {
                Err(e) => e,
                Ok(()) => {
                    assert!(false, "invalid excluded dir must fail");
                    return;
                }
            };
            assert_eq!(err.code, FileReferenceErrorCode::FileReferenceInvalidConfig);
            if !bad.is_empty() {
                assert!(!err.to_string().contains("secret_dir"));
                assert!(!err.to_string().contains("nested/name"));
            }
        }

        // Excluded count cap
        let mut cfg = FileSearchConfig::default();
        cfg.excluded_directories = (0..=MAX_EXCLUDED_DIRECTORIES)
            .map(|i| format!("dir{i}"))
            .collect();
        assert_eq!(
            cfg.validate().err().map(|e| e.code),
            Some(FileReferenceErrorCode::FileReferenceInvalidConfig)
        );
    }

    // --- Ranking, Scoring, Visibility ----------------------------------------

    #[test]
    fn score_candidate_covers_all_tiers_directory_bonus_and_empty_query() {
        let f_exact = FileReferenceCandidate::file("src/app.ts");
        let d_exact = FileReferenceCandidate::directory("src/app.ts");
        assert_eq!(score_candidate(&f_exact, ""), Some(0));
        assert_eq!(score_candidate(&d_exact, ""), Some(0));

        // Exact basename: 1000 / 1025 (case-insensitive)
        assert_eq!(score_candidate(&f_exact, "APP.TS"), Some(1_000));
        assert_eq!(score_candidate(&d_exact, "app.ts"), Some(1_025));

        // Basename prefix: 900 / 925
        assert_eq!(score_candidate(&f_exact, "app"), Some(900));
        assert_eq!(score_candidate(&d_exact, "app"), Some(925));

        // Basename contains: 700 / 725
        assert_eq!(score_candidate(&f_exact, "pp."), Some(700));
        assert_eq!(score_candidate(&d_exact, "pp."), Some(725));

        // Path contains (not basename): 500 / 525
        assert_eq!(score_candidate(&f_exact, "src/a"), Some(500));
        assert_eq!(score_candidate(&d_exact, "src/a"), Some(525));

        // Subsequence: 300 + (100 - gap) + dir_bonus
        // "src/tui.spec.ts" vs "tspc": 't'@4 (gap=4), 's'@8 (+3=7), 'p'@9 (+0=7), 'c'@11 (+1=8) => 92 => 392
        let tui = FileReferenceCandidate::file("src/tui.spec.ts");
        assert_eq!(subsequence_score("src/tui.spec.ts", "tspc"), Some(92));
        assert_eq!(score_candidate(&tui, "tspc"), Some(392));

        let tui_dir = FileReferenceCandidate::directory("src/tui.spec.ts");
        assert_eq!(score_candidate(&tui_dir, "tspc"), Some(417));
        // "ts" is a basename substring of "tui.spec.ts" (700)
        assert_eq!(score_candidate(&tui, "ts"), Some(700));

        // Large gap clamps subsequence bonus at 0 (no underflow)
        let wide = format!("a{}b", "x".repeat(150));
        assert_eq!(subsequence_score(&wide, "ab"), Some(0));
        assert_eq!(
            score_candidate(&FileReferenceCandidate::file(wide), "ab"),
            Some(300)
        );

        // Non-matching returns None
        assert_eq!(score_candidate(&f_exact, "zzz"), None);
    }

    #[test]
    fn rank_candidates_tie_breaks_and_visibility_match_upstream() {
        assert!(visible_for_global_query("src/main.rs", "main"));
        assert!(!visible_for_global_query(".hidden/secret.txt", "secret"));
        assert!(!visible_for_global_query("src/.env", "env"));
        assert!(visible_for_global_query(".hidden/secret.txt", ".hidden"));
        assert!(visible_for_global_query("src/.env", "src/.env"));

        // Tie-break on empty query: directory before file, alphabetical (NOT path length!)
        let empty_ranked = rank_candidates(
            &[
                FileReferenceCandidate::file("README.md"),
                FileReferenceCandidate::directory("src"),
                FileReferenceCandidate::directory("docs"),
            ],
            "",
            10,
        );
        assert_eq!(
            empty_ranked,
            vec![
                FileReferenceCandidate::directory("docs"),
                FileReferenceCandidate::directory("src"),
                FileReferenceCandidate::file("README.md"),
            ]
        );

        // Tie-break on non-empty query with same score: dir > file, shorter path > longer, then text
        let tied = rank_candidates(
            &[
                FileReferenceCandidate::file("longer/foo_b.ts"),
                FileReferenceCandidate::file("a/foo_b.ts"),
                FileReferenceCandidate::file("a/foo_a.ts"),
                FileReferenceCandidate::directory("z/foo_dir"),
            ],
            "foo",
            10,
        );
        // z/foo_dir gets 925 (directory bonus), all files get 900 -> shorter path first -> alpha
        assert_eq!(
            tied,
            vec![
                FileReferenceCandidate::directory("z/foo_dir"),
                FileReferenceCandidate::file("a/foo_a.ts"),
                FileReferenceCandidate::file("a/foo_b.ts"),
                FileReferenceCandidate::file("longer/foo_b.ts"),
            ]
        );

        // limit == 0 returns empty cleanly
        assert!(rank_candidates(&tied, "foo", 0).is_empty());
    }

    // --- In-Memory Index: Construction, Directory/Global List, Invalidate, Close

    #[test]
    fn in_memory_index_lists_directories_and_global_fuzzy_like_upstream() {
        let mut entries = sample_workspace_entries();
        entries.push(FileReferenceCandidate::file("src/tspc-helper.ts"));
        let cfg = FileSearchConfig {
            max_results: 20,
            max_entries: 10_000,
            excluded_directories: vec![".git".to_owned(), "node_modules".to_owned()],
        };
        let index = match InMemoryWorkspaceFileSearch::new(cfg, entries) {
            Ok(i) => i,
            Err(_) => {
                assert!(false, "valid index construction must succeed");
                return;
            }
        };

        // Root listing omits hidden and excluded entries; dirs before files alphabetically.
        assert_eq!(
            index.list(""),
            vec![
                FileReferenceCandidate::directory("docs"),
                FileReferenceCandidate::directory("src"),
                FileReferenceCandidate::file("README.md"),
            ]
        );
        // Directory scope listing
        assert_eq!(
            index.list("src/"),
            vec![
                FileReferenceCandidate::file("src/terminal-view.ts"),
                FileReferenceCandidate::file("src/tspc-helper.ts"),
                FileReferenceCandidate::file("src/tui.spec.ts"),
            ]
        );
        // Directory scope + fragment ranking (subsequence gap order)
        assert_eq!(
            index.list("src/ts"),
            vec![
                FileReferenceCandidate::file("src/tspc-helper.ts"),
                FileReferenceCandidate::file("src/tui.spec.ts"),
                FileReferenceCandidate::file("src/terminal-view.ts"),
            ]
        );
        // Backslash normalization works identically to forward slash
        assert_eq!(index.list("src\\ts"), index.list("src/ts"));
        // Spaces in directory fragment
        assert_eq!(
            index.list("docs/design n"),
            vec![FileReferenceCandidate::file("docs/design notes.md")]
        );
        // Excluded directory yields empty; traversing out of excluded via .. resolves lexically
        assert_eq!(index.list("node_modules/"), Vec::new());
        assert_eq!(
            index.list("node_modules/../docs/"),
            vec![FileReferenceCandidate::file(
                "node_modules/../docs/design notes.md"
            )]
        );
        // Hidden directory explicitly descended lists its non-hidden children
        assert_eq!(
            index.list(".hidden/"),
            vec![FileReferenceCandidate::file(".hidden/secret.txt")]
        );
        // Root dot-fragment reveals hidden root entries
        assert_eq!(
            index.list("./.h"),
            vec![FileReferenceCandidate::directory("./.hidden")]
        );
        // Escape root / missing / file-as-directory return empty
        assert_eq!(index.list("../"), Vec::new());
        assert_eq!(index.list("src/../../"), Vec::new());
        assert_eq!(index.list("missing/"), Vec::new());
        assert_eq!(index.list("README.md/"), Vec::new());
        assert_eq!(index.list("/abs/path/"), Vec::new());

        // Global bare queries with hidden filtering
        assert_eq!(
            index.list("README.md"),
            vec![FileReferenceCandidate::file("README.md")]
        );
        assert_eq!(
            index.list("terminal"),
            vec![FileReferenceCandidate::file("src/terminal-view.ts")]
        );
        assert_eq!(index.list("secret"), Vec::new());
        assert_eq!(
            index.list(".hidden"),
            vec![
                FileReferenceCandidate::directory(".hidden"),
                FileReferenceCandidate::file(".hidden/secret.txt"),
            ]
        );

        let closed = index.close();
        assert!(closed.is_closed());
        assert_eq!(closed.entry_count(), 0);
        assert_eq!(closed.list("README"), Vec::new());
        assert_eq!(closed.list(""), Vec::new());
        assert_eq!(closed.list("src/"), Vec::new());
    }

    #[test]
    fn in_memory_index_enforces_max_entries_exclusions_lib_and_invalidation() {
        // Default exclusions filter dist/* while keeping lib/* (search.spec.ts:266-283)
        let mut index = InMemoryWorkspaceFileSearch::with_defaults(vec![
            FileReferenceCandidate::directory("dist"),
            FileReferenceCandidate::file("dist/terminal-view.js"),
            FileReferenceCandidate::directory("src"),
            FileReferenceCandidate::file("src/terminal-view.ts"),
            FileReferenceCandidate::directory("lib"),
            FileReferenceCandidate::file("lib/gem-entry.rb"),
            // Regular file named "build" at root is NOT excluded (only directories named "build")
            FileReferenceCandidate::file("build"),
        ]);
        assert_eq!(
            index.list("terminal-view"),
            vec![FileReferenceCandidate::file("src/terminal-view.ts")]
        );
        assert_eq!(index.list("dist/"), Vec::new());
        assert_eq!(
            index.list("gem-entry"),
            vec![FileReferenceCandidate::file("lib/gem-entry.rb")]
        );
        assert_eq!(
            index.list("build"),
            vec![FileReferenceCandidate::file("build")]
        );

        // Invalidation counter & staleness tracking
        assert_eq!(index.invalidation_count(), 0);
        assert_eq!(index.settled_at(), 0);
        assert!(!index.is_stale());
        index.invalidate();
        index.invalidate();
        assert_eq!(index.invalidation_count(), 2);
        assert!(index.is_stale());
        // Stale index still answers until entries are replaced
        assert_eq!(
            index.list("gem-entry"),
            vec![FileReferenceCandidate::file("lib/gem-entry.rb")]
        );
        index.replace_entries(vec![FileReferenceCandidate::file("fresh-file.ts")]);
        assert!(!index.is_stale());
        assert_eq!(index.settled_at(), 2);
        assert_eq!(
            index.list("fresh"),
            vec![FileReferenceCandidate::file("fresh-file.ts")]
        );
        let closed = index.close();
        assert_eq!(closed.invalidation_count(), 2);
        assert_eq!(closed.list("fresh"), Vec::new());

        // max_entries cap counts only kept non-excluded entries
        let cfg = FileSearchConfig {
            max_results: 1,
            max_entries: 2,
            excluded_directories: vec!["node_modules".to_owned()],
        };
        let capped = match InMemoryWorkspaceFileSearch::new(
            cfg,
            vec![
                FileReferenceCandidate::directory("node_modules"),
                FileReferenceCandidate::file("node_modules/a.js"),
                FileReferenceCandidate::file("a.rs"),
                FileReferenceCandidate::file("b.rs"),
                FileReferenceCandidate::file("c.rs"),
            ],
        ) {
            Ok(i) => i,
            Err(_) => {
                assert!(false, "capped index must build");
                return;
            }
        };
        assert_eq!(capped.entry_count(), 2);
        // max_results == 1 truncates to 1 candidate
        assert_eq!(capped.list("rs"), vec![FileReferenceCandidate::file("a.rs")]);
        let _ = capped.close();
    }

    #[test]
    fn boundaries_empty_index_cjk_overlong_deep_paths_and_debug_redaction() {
        // Empty index
        let empty = InMemoryWorkspaceFileSearch::with_defaults(Vec::new());
        assert!(empty.is_empty());
        assert_eq!(empty.list(""), Vec::new());
        assert_eq!(empty.list("src/"), Vec::new());
        assert_eq!(empty.list("anything"), Vec::new());
        let _ = empty.close();

        // Non-ASCII / CJK paths & queries + oversized/deep inputs never panic
        let deep_path = (0..(MAX_PATH_DEPTH + 5))
            .map(|i| format!("d{i}"))
            .collect::<Vec<_>>()
            .join("/");
        let huge_path = "x".repeat(MAX_PATH_BYTES + 10);
        let idx = InMemoryWorkspaceFileSearch::with_defaults(vec![
            FileReferenceCandidate::directory("文档"),
            FileReferenceCandidate::file("文档/设计说明.md"),
            FileReferenceCandidate::file("src/🚀launch.rs"),
            FileReferenceCandidate::file(deep_path),
            FileReferenceCandidate::file(huge_path),
            FileReferenceCandidate::file("../escape.rs"),
            FileReferenceCandidate::file("nul\0file.rs"),
            FileReferenceCandidate::file(""),
        ]);
        // Only the 3 valid entries survive normalization/bounds
        assert_eq!(idx.entry_count(), 3);
        assert_eq!(
            idx.list("设计"),
            vec![FileReferenceCandidate::file("文档/设计说明.md")]
        );
        assert_eq!(
            idx.list("文档/"),
            vec![FileReferenceCandidate::file("文档/设计说明.md")]
        );
        assert_eq!(
            idx.list("🚀"),
            vec![FileReferenceCandidate::file("src/🚀launch.rs")]
        );
        // Overlong query and over-deep directory query return empty cleanly
        let huge_query = "q".repeat(MAX_QUERY_BYTES + 1);
        assert_eq!(idx.list(&huge_query), Vec::new());
        let deep_query = format!(
            "{}/",
            (0..(MAX_PATH_DEPTH + 10))
                .map(|_| "a")
                .collect::<Vec<_>>()
                .join("/")
        );
        assert_eq!(idx.list(&deep_query), Vec::new());

        // Debug redaction: no raw paths, queries, or excluded directory names leak into Debug
        let secret_path = "SECRET_WORKSPACE_PATH_991122/file.rs";
        let secret_prefix = "@SECRET_TOKEN_PREFIX_334455";
        let secret_query = "SECRET_QUERY_VALUE_556677";
        let secret_excl = "SECRET_EXCLUDED_DIR_778899";

        let tok = ActiveAtToken {
            prefix: secret_prefix.to_owned(),
            query: secret_query.to_owned(),
            quoted: false,
        };
        let tok_dbg = format!("{tok:?}");
        assert!(!tok_dbg.contains(secret_prefix));
        assert!(!tok_dbg.contains(secret_query));

        let cand = FileReferenceCandidate::file(secret_path);
        assert!(!format!("{cand:?}").contains(secret_path));

        let cfg = FileSearchConfig {
            max_results: 10,
            max_entries: 100,
            excluded_directories: vec![secret_excl.to_owned()],
        };
        assert!(!format!("{cfg:?}").contains(secret_excl));

        let secret_idx = match InMemoryWorkspaceFileSearch::new(cfg, vec![cand]) {
            Ok(i) => i,
            Err(_) => {
                assert!(false, "secret_idx must build");
                return;
            }
        };
        let idx_dbg = format!("{secret_idx:?}");
        assert!(!idx_dbg.contains(secret_path));
        assert!(!idx_dbg.contains(secret_excl));
        let closed_dbg = format!("{:?}", secret_idx.close());
        assert!(!closed_dbg.contains(secret_path));
        let _ = idx.close();
    }
}
