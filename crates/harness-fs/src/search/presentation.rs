//! Replayable `glob` / `grep` search-card presentation metadata, byte-bounded
//! meta projection, and defensive replay narrowing.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:38-192`
//!     (`SearchMeta`, `groupMatchesByFile`, `capMetaBytes`, `grepSearchMeta`,
//!     `globSearchMeta`, `searchViewFromMeta`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:285-310`
//!     (`presentGlobCall`, `presentGlobResult`)
//!   - `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:250-285`
//!     (`presentGrepCall`, `presentGrepResult`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `SearchMeta` and
//!     `SearchResultView` preventing mismatched `shape` vs payload)

use std::collections::HashMap;

use crate::search::core::{GrepMatch, RetainedItems};
use crate::search::json::{parse_json, JsonVal};
use crate::tools::json_escape;

/// Pending-call card view returned while `glob` or `grep` runs
/// (`upstream/dsh/packages/fs/tool-fs-search/src/glob.ts:287-290`,
/// `upstream/dsh/packages/fs/tool-fs-search/src/grep.ts:252-256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericCallView {
    pub card: &'static str,
    pub title: String,
    pub kind: &'static str,
    pub raw_input: String,
}

/// One matched line inside a grouped file entry
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:44`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchLineMatch {
    pub line_number: usize,
    pub line: String,
}

/// One file's grouped matches in first-seen file order
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchFileMatches {
    pub path: String,
    pub matches: Vec<SearchLineMatch>,
}

/// Serialized search presentation metadata attached to `tool/result`
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:38-41`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchMeta {
    Matches {
        files: Vec<SearchFileMatches>,
        truncated: bool,
        total: usize,
    },
    Paths {
        paths: Vec<String>,
        truncated: bool,
        total: usize,
    },
}

impl SearchMeta {
    /// Exact wire JSON serialization matching DSH `JSON.stringify(meta)`.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        match self {
            Self::Matches {
                files,
                truncated,
                total,
            } => {
                out.push_str("{\"shape\":\"matches\",\"files\":[");
                for (i, f) in files.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str("{\"path\":");
                    out.push_str(&json_escape(&f.path));
                    out.push_str(",\"matches\":[");
                    for (j, m) in f.matches.iter().enumerate() {
                        if j > 0 {
                            out.push(',');
                        }
                        out.push_str("{\"lineNumber\":");
                        out.push_str(&m.line_number.to_string());
                        out.push_str(",\"line\":");
                        out.push_str(&json_escape(&m.line));
                        out.push('}');
                    }
                    out.push_str("]}");
                }
                out.push_str("],\"truncated\":");
                out.push_str(if *truncated { "true" } else { "false" });
                out.push_str(",\"total\":");
                out.push_str(&total.to_string());
                out.push('}');
            }
            Self::Paths {
                paths,
                truncated,
                total,
            } => {
                out.push_str("{\"shape\":\"paths\",\"paths\":[");
                for (i, p) in paths.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&json_escape(p));
                }
                out.push_str("],\"truncated\":");
                out.push_str(if *truncated { "true" } else { "false" });
                out.push_str(",\"total\":");
                out.push_str(&total.to_string());
                out.push('}');
            }
        }
        out
    }
}

/// Narrowed replayable search card view (`card: "search"`)
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:176-191`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchResultView {
    Matches {
        card: &'static str,
        files: Vec<SearchFileMatches>,
        truncated: bool,
        total: usize,
    },
    Paths {
        card: &'static str,
        paths: Vec<String>,
        truncated: bool,
        total: usize,
    },
}

/// Group flat matches by file (first-seen order) into expandable per-file groups
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:58-67`).
pub fn group_matches_by_file(matches: &[GrepMatch]) -> Vec<SearchFileMatches> {
    let mut index_by_path: HashMap<&str, usize> = HashMap::new();
    let mut grouped: Vec<SearchFileMatches> = Vec::new();
    for m in matches {
        let entry = SearchLineMatch {
            line_number: m.line_number,
            line: m.line.clone(),
        };
        if let Some(&idx) = index_by_path.get(m.path.as_str()) {
            grouped[idx].matches.push(entry);
        } else {
            let idx = grouped.len();
            index_by_path.insert(m.path.as_str(), idx);
            grouped.push(SearchFileMatches {
                path: m.path.clone(),
                matches: vec![entry],
            });
        }
    }
    grouped
}

/// Drop trailing top-level items (file groups or paths) until serialized meta fits
/// `max_meta_bytes`, marking `truncated = true` while preserving `total` and never
/// dropping the final remaining item
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:86-97`).
fn cap_meta_bytes(meta: SearchMeta, max_meta_bytes: usize) -> SearchMeta {
    if meta.to_json().len() <= max_meta_bytes {
        return meta;
    }
    match meta {
        SearchMeta::Matches {
            mut files, total, ..
        } => {
            while files.len() > 1 {
                let candidate = SearchMeta::Matches {
                    files: files.clone(),
                    truncated: true,
                    total,
                };
                if candidate.to_json().len() <= max_meta_bytes {
                    return candidate;
                }
                files.pop();
            }
            SearchMeta::Matches {
                files,
                truncated: true,
                total,
            }
        }
        SearchMeta::Paths {
            mut paths, total, ..
        } => {
            while paths.len() > 1 {
                let candidate = SearchMeta::Paths {
                    paths: paths.clone(),
                    truncated: true,
                    total,
                };
                if candidate.to_json().len() <= max_meta_bytes {
                    return candidate;
                }
                paths.pop();
            }
            SearchMeta::Paths {
                paths,
                truncated: true,
                total,
            }
        }
    }
}

/// Project retained `grep` matches into byte-bounded [`SearchMeta`]
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:109-117`).
pub fn grep_search_meta(retained: &RetainedItems<GrepMatch>, max_meta_bytes: usize) -> SearchMeta {
    let meta = SearchMeta::Matches {
        files: group_matches_by_file(&retained.items),
        truncated: retained.truncated,
        total: retained.seen,
    };
    cap_meta_bytes(meta, max_meta_bytes)
}

/// Project retained or sampled `glob` paths into byte-bounded [`SearchMeta`]
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:135-143`).
pub fn glob_search_meta(
    items: &[String],
    truncated: bool,
    seen: usize,
    max_meta_bytes: usize,
) -> SearchMeta {
    let meta = SearchMeta::Paths {
        paths: items.to_vec(),
        truncated,
        total: seen,
    };
    cap_meta_bytes(meta, max_meta_bytes)
}

/// Narrow a typed [`SearchMeta`] into a [`SearchResultView`].
pub fn search_view_from_meta(meta: Option<&SearchMeta>) -> Option<SearchResultView> {
    match meta? {
        SearchMeta::Matches {
            files,
            truncated,
            total,
        } => Some(SearchResultView::Matches {
            card: "search",
            files: files.clone(),
            truncated: *truncated,
            total: *total,
        }),
        SearchMeta::Paths {
            paths,
            truncated,
            total,
        } => Some(SearchResultView::Paths {
            card: "search",
            paths: paths.clone(),
            truncated: *truncated,
            total: *total,
        }),
    }
}

/// Defensively narrow opaque live or replayed JSON metadata into a [`SearchResultView`]
/// (`upstream/dsh/packages/fs/tool-fs-search/src/presentation.ts:146-191`).
///
/// Malformed or absent metadata returns `None` so callers fall back to a generic card.
/// Zero-result payloads (`files: []` / `paths: []`) narrow to a valid empty card.
pub fn search_view_from_json(raw: &str) -> Option<SearchResultView> {
    let parsed = parse_json(raw).ok()?;
    let obj = parsed.as_object()?;
    let truncated = obj.get("truncated")?.as_bool()?;
    let total = obj.get("total")?.as_usize()?;
    let shape = obj.get("shape")?.as_str()?;

    match shape {
        "matches" => {
            let files_val = obj.get("files")?.as_array()?;
            let mut files = Vec::with_capacity(files_val.len());
            for item in files_val {
                let fobj = item.as_object()?;
                let path = fobj.get("path")?.as_str()?.to_owned();
                let matches_val = fobj.get("matches")?.as_array()?;
                let mut matches = Vec::with_capacity(matches_val.len());
                for m in matches_val {
                    let mobj = m.as_object()?;
                    let line_number = mobj.get("lineNumber")?.as_usize()?;
                    let line = mobj.get("line")?.as_str()?.to_owned();
                    matches.push(SearchLineMatch { line_number, line });
                }
                files.push(SearchFileMatches { path, matches });
            }
            Some(SearchResultView::Matches {
                card: "search",
                files,
                truncated,
                total,
            })
        }
        "paths" => {
            let paths_val = obj.get("paths")?.as_array()?;
            let mut paths = Vec::with_capacity(paths_val.len());
            for item in paths_val {
                match item {
                    JsonVal::Str(s) => paths.push(s.clone()),
                    _ => return None,
                }
            }
            Some(SearchResultView::Paths {
                card: "search",
                paths,
                truncated,
                total,
            })
        }
        _ => None,
    }
}
