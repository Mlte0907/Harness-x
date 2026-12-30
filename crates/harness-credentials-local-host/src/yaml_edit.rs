//! Comment-preserving line-level YAML document editor for
//! `harness-credentials-local-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:528-603`
//!     (`mutableDocument`, `renderRef`, `renderRecord`, `deleteSectionEntry`:
//!     preserve comments, blank lines, key order, value spellings, big integer
//!     literals, and foreign top-level keys across single-entry ref/record edits;
//!     stamp `version: DOCUMENT_VERSION` on every edit; delete section first
//!     entry's leading comment block without transferring it to the next entry;
//!     leave no orphan comments when a section empties to `{}`)
//!   - `upstream/dsh/packages/credentials/credentials-local/tests/local.spec.ts:360-456`
//!     (`unknown top-level keys + big integer 9007199254740993`, comment/blank-line
//!     preservation, first-entry annotation removal, empty `{}` section)
//!   - `upstream/dsh/packages/credentials/credentials-local/tests/records.spec.ts:236-249`
//!     (removing a later record leaves the first record's annotation intact)
//!   - `upstream/dsh/packages/credentials/credentials-local/tests/review-fixes.spec.ts:137-146`
//!     (sibling `|-` block scalar preserved verbatim while patching another entry)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (zero new third-party dependencies; `declared_caps() == [Cap::Fs]`)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (best-effort
//!     overwrite of temporary secret-bearing strings on error paths)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (closed
//!     `YamlEditFallbackReason` and `DocumentEdit` enums, Bar v2 byte/line/depth
//!     caps, checked arithmetic, zero `unwrap`/`expect`/`panic`, zero secret echo)
//! - **Fail-closed fallback contract** (`docs/tasks/M2-batch53.yaml` M2-104):
//!   - Structures that cannot be safely edited line-by-line (flow mapping/sequence
//!     at root or target section, multi-line flow collection, YAML anchors `&` /
//!     aliases `*`, YAML tags `!`, explicit complex keys `?`, directives `%` /
//!     document markers `---`/`...`, multi-line quoted/plain scalars, keep-chomp
//!     `|+`/`>+` or explicit-indent block scalars, tab indentation, bare `\r`,
//!     irregular indentation, or complex key escapes) return
//!     [`CommentPreservingOutcome::Fallback`] so the caller deterministically
//!     re-renders from the validated `ConfigValue` tree and verifies round-trip
//!     semantic equality.

use std::collections::BTreeSet;

use harness_config::ConfigValue;
use harness_credentials_local::DOCUMENT_VERSION;

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::secret::{
    overwrite_string_best_effort, push_checked, render_map_entry, render_yaml_double_quoted_str,
    render_yaml_key,
};

/// Bar v2 cap on line count accepted by the line-level YAML editor.
pub(crate) const MAX_EDIT_LINES: usize = 65_536;

/// Default indentation (spaces) when creating a new section or populating an empty section.
const DEFAULT_SECTION_INDENT: usize = 2;

/// Single-entry edit operation mirroring upstream `renderRef` / `renderRecord`
/// (`credentials-local/src/index.ts:547-566`).
pub(crate) enum DocumentEdit<'a> {
    SetRef {
        key: &'a str,
        value: &'a str,
    },
    DeleteRef {
        key: &'a str,
    },
    SetRecord {
        key: &'a str,
        value: &'a ConfigValue,
    },
    DeleteRecord {
        key: &'a str,
    },
}

impl DocumentEdit<'_> {
    fn section_name(&self) -> &'static str {
        match self {
            Self::SetRef { .. } | Self::DeleteRef { .. } => "refs",
            Self::SetRecord { .. } | Self::DeleteRecord { .. } => "records",
        }
    }
}

/// Closed reason enum explaining why a document fell back from comment-preserving
/// line editing to canonical deterministic rendering. Carries zero document text,
/// key names, or secret bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum YamlEditFallbackReason {
    UnsupportedLineEnding,
    DocumentDirectiveOrMarker,
    TabIndentation,
    NonZeroRootIndent,
    IrregularIndentation,
    FlowCollection,
    AnchorOrAlias,
    YamlTag,
    ExplicitMappingKey,
    MultilineScalar,
    ComplexKeySyntax,
    ComplexValueSyntax,
    MalformedMappingLine,
    DuplicateOrAmbiguousKey,
    UnexpectedSectionState,
}

/// Outcome of attempting a comment-preserving line-level YAML edit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CommentPreservingOutcome {
    /// Edited text ready for round-trip verification and commit.
    Edited(String),
    /// Document uses syntax outside the safe line-level edit subset; caller
    /// should fall back to canonical `render_yaml_document`.
    Fallback(YamlEditFallbackReason),
}

/// Owned string wrapper that overwrites its heap buffer on drop (best-effort in
/// safe Rust) so raw secret-bearing document text is wiped on every exit path.
pub(crate) struct ZeroizingString(Option<String>);

impl ZeroizingString {
    pub(crate) fn new(s: String) -> Self {
        Self(Some(s))
    }

    pub(crate) fn as_str(&self) -> &str {
        match self.0.as_deref() {
            Some(s) => s,
            None => "",
        }
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        if let Some(s) = self.0.take() {
            overwrite_string_best_effort(s);
        }
    }
}

#[derive(Clone, Copy)]
struct RawLine<'a> {
    raw: &'a str,
    content: &'a str,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueTail<'a> {
    Empty { inline_comment: Option<&'a str> },
    EmptyFlowMap { inline_comment: Option<&'a str> },
    Flow,
    BlockScalar,
    InlineScalar { inline_comment: Option<&'a str> },
}

struct MappingEntry<'a> {
    trivia_start: usize,
    key_line: usize,
    body_end: usize,
    key: String,
    raw_key: &'a str,
    value_tail: ValueTail<'a>,
}

struct LineReplacement {
    start: usize,
    end: usize,
    text: String,
}

/// Attempt a comment-preserving single-entry YAML edit on an already-validated
/// existing credentials document `text`.
///
/// - Enforces Bar v2 `max_bytes`, [`MAX_EDIT_LINES`], and `max_depth` fail-closed
///   with [`CredentialsHostErrorCode::LimitExceeded`] (never silently falling back
///   on resource limit breaches).
/// - Returns [`CommentPreservingOutcome::Fallback`] on any YAML construct outside
///   the verified safe block-mapping subset.
/// - Never panics and never echoes secrets into error fields.
pub(crate) fn apply_comment_preserving_edit(
    text: &str,
    edit: DocumentEdit<'_>,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<CommentPreservingOutcome, CredentialsHostError> {
    if text.len() > max_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("credentials document <= {max_bytes} bytes"),
            format!("document_bytes={}", text.len()),
            location,
            "reduce credentials document size within max_document_bytes",
        ));
    }
    if max_depth == 0 {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            "YAML max_depth >= 1",
            "max_depth=0",
            location,
            "configure a positive max_depth",
        ));
    }

    let lines = match split_raw_lines(text, MAX_EDIT_LINES, location)? {
        Ok(lines) => lines,
        Err(reason) => return Ok(CommentPreservingOutcome::Fallback(reason)),
    };

    if let Err(reason) = scan_document_safety(&lines) {
        return Ok(CommentPreservingOutcome::Fallback(reason));
    }

    let eol = detect_eol(&lines);

    let top_entries = match parse_mapping_entries(&lines, 0, lines.len(), 0) {
        Ok(entries) => entries,
        Err(reason) => return Ok(CommentPreservingOutcome::Fallback(reason)),
    };

    let mut replacements: Vec<LineReplacement> = Vec::with_capacity(2);

    // 1. Version stamp (`mutableDocument` `index.ts:535-539`): always write/rewrite
    //    `version` to `DOCUMENT_VERSION`.
    let version_idx = top_entries.iter().position(|e| e.key == "version");
    match version_idx {
        Some(idx) => {
            let entry = &top_entries[idx];
            let inline_comment = match entry.value_tail {
                ValueTail::InlineScalar { inline_comment }
                | ValueTail::Empty { inline_comment }
                | ValueTail::EmptyFlowMap { inline_comment } => inline_comment,
                ValueTail::Flow => {
                    return Ok(CommentPreservingOutcome::Fallback(
                        YamlEditFallbackReason::FlowCollection,
                    ));
                }
                ValueTail::BlockScalar => {
                    return Ok(CommentPreservingOutcome::Fallback(
                        YamlEditFallbackReason::MultilineScalar,
                    ));
                }
            };
            let mut version_line = String::new();
            push_checked(&mut version_line, "version: ", max_bytes, location)?;
            let ver_str = DOCUMENT_VERSION.to_string();
            push_checked(&mut version_line, &ver_str, max_bytes, location)?;
            if let Some(comment) = inline_comment {
                push_checked(&mut version_line, comment, max_bytes, location)?;
            }
            push_checked(&mut version_line, eol, max_bytes, location)?;
            replacements.push(LineReplacement {
                start: entry.key_line,
                end: entry.body_end,
                text: version_line,
            });
        }
        None => {
            // Only possible on an empty or comment-only document (validation
            // rejects non-empty documents missing `version`).
            if !top_entries.is_empty() {
                return Ok(CommentPreservingOutcome::Fallback(
                    YamlEditFallbackReason::UnexpectedSectionState,
                ));
            }
            let mut version_line = String::new();
            push_checked(&mut version_line, "version: ", max_bytes, location)?;
            let ver_str = DOCUMENT_VERSION.to_string();
            push_checked(&mut version_line, &ver_str, max_bytes, location)?;
            push_checked(&mut version_line, eol, max_bytes, location)?;
            replacements.push(LineReplacement {
                start: lines.len(),
                end: lines.len(),
                text: version_line,
            });
        }
    }

    // 2. Apply the single-entry section edit (`renderRef` / `renderRecord` / `deleteSectionEntry`).
    let section_name = edit.section_name();
    let section_idx = top_entries.iter().position(|e| e.key == section_name);

    let section_replacement = match section_idx {
        Some(idx) => {
            match plan_existing_section_edit(
                &lines,
                &top_entries[idx],
                &edit,
                eol,
                max_depth,
                max_bytes,
                location,
            )? {
                Ok(rep) => rep,
                Err(reason) => return Ok(CommentPreservingOutcome::Fallback(reason)),
            }
        }
        None => {
            match plan_new_section_edit(
                &lines,
                &top_entries,
                &edit,
                eol,
                max_depth,
                max_bytes,
                location,
            )? {
                Ok(rep) => rep,
                Err(reason) => return Ok(CommentPreservingOutcome::Fallback(reason)),
            }
        }
    };
    replacements.push(section_replacement);

    // Stable sort preserves insertion order when two insertions share the same index
    // (e.g., comment-only document inserting `version: 1` then `refs:`).
    replacements.sort_by_key(|r| r.start);

    // Defense-in-depth overlap check.
    for pair in replacements.windows(2) {
        if pair[0].end > pair[1].start {
            for r in replacements {
                overwrite_string_best_effort(r.text);
            }
            return Ok(CommentPreservingOutcome::Fallback(
                YamlEditFallbackReason::UnexpectedSectionState,
            ));
        }
    }

    let assembled = assemble_document(&lines, replacements, eol, max_bytes, location)?;
    Ok(CommentPreservingOutcome::Edited(assembled))
}

fn plan_existing_section_edit(
    lines: &[RawLine<'_>],
    section: &MappingEntry<'_>,
    edit: &DocumentEdit<'_>,
    eol: &str,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<Result<LineReplacement, YamlEditFallbackReason>, CredentialsHostError> {
    let section_name = edit.section_name();
    let section_inline_comment = match section.value_tail {
        ValueTail::Empty { inline_comment } => inline_comment,
        ValueTail::EmptyFlowMap { inline_comment } => {
            return plan_empty_section_edit(
                section,
                inline_comment,
                edit,
                eol,
                max_depth,
                max_bytes,
                location,
            );
        }
        ValueTail::InlineScalar { inline_comment } => {
            // Only `null` / `~` is a valid empty section scalar (`refs: null`).
            let raw_val = section_scalar_token(lines[section.key_line].content);
            if matches!(raw_val, Some("null" | "Null" | "NULL" | "~")) {
                return plan_empty_section_edit(
                    section,
                    inline_comment,
                    edit,
                    eol,
                    max_depth,
                    max_bytes,
                    location,
                );
            }
            return Ok(Err(YamlEditFallbackReason::UnexpectedSectionState));
        }
        ValueTail::Flow => return Ok(Err(YamlEditFallbackReason::FlowCollection)),
        ValueTail::BlockScalar => return Ok(Err(YamlEditFallbackReason::MultilineScalar)),
    };

    let body_start = section.key_line.saturating_add(1);
    let body_end = section.body_end;

    // Determine child indentation from the first non-blank, non-comment line in the section.
    let first_content = (body_start..body_end).find(|&i| !is_blank_or_comment(lines[i].content));
    let Some(first_content_idx) = first_content else {
        // Section exists as `refs:` (with optional comments) and zero entries.
        return match edit {
            DocumentEdit::DeleteRef { .. } | DocumentEdit::DeleteRecord { .. } => {
                Ok(Err(YamlEditFallbackReason::UnexpectedSectionState))
            }
            DocumentEdit::SetRef { .. } | DocumentEdit::SetRecord { .. } => {
                let rendered = render_section_entry(
                    edit,
                    None,
                    None,
                    DEFAULT_SECTION_INDENT,
                    eol,
                    max_depth,
                    max_bytes,
                    location,
                )?;
                Ok(Ok(LineReplacement {
                    start: body_end,
                    end: body_end,
                    text: rendered,
                }))
            }
        };
    };

    let entry_indent = match line_indent(lines[first_content_idx].content) {
        Ok(ind) if ind > 0 => ind,
        Ok(_) => return Ok(Err(YamlEditFallbackReason::IrregularIndentation)),
        Err(reason) => return Ok(Err(reason)),
    };

    let entries = match parse_mapping_entries(lines, body_start, body_end, entry_indent) {
        Ok(entries) => entries,
        Err(reason) => return Ok(Err(reason)),
    };

    // Refuse line-level editing if any entry inside the target section uses flow syntax
    // directly on its entry line (e.g. `llm-pi-ai/codex: { kind: api-key }`).
    if entries
        .iter()
        .any(|e| matches!(e.value_tail, ValueTail::Flow | ValueTail::EmptyFlowMap { .. }))
    {
        return Ok(Err(YamlEditFallbackReason::FlowCollection));
    }

    match edit {
        DocumentEdit::SetRef { key, .. } | DocumentEdit::SetRecord { key, .. } => {
            if let Some(target) = entries.iter().find(|e| e.key == *key) {
                let preserved_inline = match (edit, target.value_tail) {
                    (
                        DocumentEdit::SetRef { .. },
                        ValueTail::InlineScalar { inline_comment },
                    ) => inline_comment,
                    _ => None,
                };
                let preserved_key = Some(target.raw_key);
                let rendered = render_section_entry(
                    edit,
                    preserved_key,
                    preserved_inline,
                    entry_indent,
                    eol,
                    max_depth,
                    max_bytes,
                    location,
                )?;
                Ok(Ok(LineReplacement {
                    start: target.key_line,
                    end: target.body_end,
                    text: rendered,
                }))
            } else {
                // New entry inserts deterministically at the end of the section.
                let rendered = render_section_entry(
                    edit,
                    None,
                    None,
                    entry_indent,
                    eol,
                    max_depth,
                    max_bytes,
                    location,
                )?;
                Ok(Ok(LineReplacement {
                    start: body_end,
                    end: body_end,
                    text: rendered,
                }))
            }
        }
        DocumentEdit::DeleteRef { key } | DocumentEdit::DeleteRecord { key } => {
            let Some(pos) = entries.iter().position(|e| e.key == *key) else {
                return Ok(Err(YamlEditFallbackReason::UnexpectedSectionState));
            };

            if entries.len() == 1 {
                // Section becomes empty: rewrite as `<section>: {}` and drop all
                // interior comments so no orphan comments remain (`index.ts:584-603`,
                // `local.spec.ts:449-456`). Top-level comments above `<section>:` stay!
                let mut text = String::new();
                push_checked(&mut text, section_name, max_bytes, location)?;
                push_checked(&mut text, ": {}", max_bytes, location)?;
                if let Some(comment) = section_inline_comment {
                    push_checked(&mut text, comment, max_bytes, location)?;
                }
                push_checked(&mut text, eol, max_bytes, location)?;
                Ok(Ok(LineReplacement {
                    start: section.key_line,
                    end: section.body_end,
                    text,
                }))
            } else if pos == 0 {
                // Deleting the first entry takes its preceding comment block (attached
                // to the section map in upstream `deleteSectionEntry`) and strips any
                // blank lines left directly beneath `<section>:` before the new first
                // entry's own comments/key.
                let mut delete_end = entries[0].body_end;
                let next_key_line = entries[1].key_line;
                while delete_end < next_key_line && is_blank(lines[delete_end].content) {
                    delete_end = delete_end.saturating_add(1);
                }
                Ok(Ok(LineReplacement {
                    start: body_start,
                    end: delete_end,
                    text: String::new(),
                }))
            } else {
                // Deleting a non-first entry removes its own preceding trivia + body
                // while leaving the first entry's annotation and every other entry's
                // comments intact (`records.spec.ts:236-249`).
                let target = &entries[pos];
                Ok(Ok(LineReplacement {
                    start: target.trivia_start,
                    end: target.body_end,
                    text: String::new(),
                }))
            }
        }
    }
}

fn plan_empty_section_edit(
    section: &MappingEntry<'_>,
    inline_comment: Option<&str>,
    edit: &DocumentEdit<'_>,
    eol: &str,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<Result<LineReplacement, YamlEditFallbackReason>, CredentialsHostError> {
    match edit {
        DocumentEdit::DeleteRef { .. } | DocumentEdit::DeleteRecord { .. } => {
            Ok(Err(YamlEditFallbackReason::UnexpectedSectionState))
        }
        DocumentEdit::SetRef { .. } | DocumentEdit::SetRecord { .. } => {
            let mut text = String::new();
            push_checked(&mut text, section.raw_key, max_bytes, location)?;
            push_checked(&mut text, ":", max_bytes, location)?;
            if let Some(comment) = inline_comment {
                push_checked(&mut text, comment, max_bytes, location)?;
            }
            push_checked(&mut text, eol, max_bytes, location)?;
            let entry_text = render_section_entry(
                edit,
                None,
                None,
                DEFAULT_SECTION_INDENT,
                eol,
                max_depth,
                max_bytes,
                location,
            )?;
            if let Err(err) = push_checked(&mut text, &entry_text, max_bytes, location) {
                overwrite_string_best_effort(entry_text);
                overwrite_string_best_effort(text);
                return Err(err);
            }
            overwrite_string_best_effort(entry_text);
            Ok(Ok(LineReplacement {
                start: section.key_line,
                end: section.body_end,
                text,
            }))
        }
    }
}

fn plan_new_section_edit(
    lines: &[RawLine<'_>],
    top_entries: &[MappingEntry<'_>],
    edit: &DocumentEdit<'_>,
    eol: &str,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<Result<LineReplacement, YamlEditFallbackReason>, CredentialsHostError> {
    match edit {
        DocumentEdit::DeleteRef { .. } | DocumentEdit::DeleteRecord { .. } => {
            return Ok(Err(YamlEditFallbackReason::UnexpectedSectionState));
        }
        DocumentEdit::SetRef { .. } | DocumentEdit::SetRecord { .. } => {}
    }

    // Canonical section order: `version` -> `refs` -> `records` (preserving any
    // foreign top-level keys where the user placed them).
    let insert_pos = match edit.section_name() {
        "refs" => {
            if let Some(records) = top_entries.iter().find(|e| e.key == "records") {
                // Insert before `records`'s leading comments so its section comment stays attached.
                records.trivia_start
            } else if let Some(version) = top_entries.iter().find(|e| e.key == "version") {
                version.body_end
            } else {
                lines.len()
            }
        }
        "records" => {
            if let Some(refs) = top_entries.iter().find(|e| e.key == "refs") {
                refs.body_end
            } else if let Some(version) = top_entries.iter().find(|e| e.key == "version") {
                version.body_end
            } else {
                lines.len()
            }
        }
        _ => lines.len(),
    };

    let mut text = String::new();
    push_checked(&mut text, edit.section_name(), max_bytes, location)?;
    push_checked(&mut text, ":", max_bytes, location)?;
    push_checked(&mut text, eol, max_bytes, location)?;

    let entry_text = render_section_entry(
        edit,
        None,
        None,
        DEFAULT_SECTION_INDENT,
        eol,
        max_depth,
        max_bytes,
        location,
    )?;
    if let Err(err) = push_checked(&mut text, &entry_text, max_bytes, location) {
        overwrite_string_best_effort(entry_text);
        overwrite_string_best_effort(text);
        return Err(err);
    }
    overwrite_string_best_effort(entry_text);

    Ok(Ok(LineReplacement {
        start: insert_pos,
        end: insert_pos,
        text,
    }))
}

#[allow(clippy::too_many_arguments)]
fn render_section_entry(
    edit: &DocumentEdit<'_>,
    preserved_raw_key: Option<&str>,
    preserved_inline_comment: Option<&str>,
    indent: usize,
    eol: &str,
    max_depth: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, CredentialsHostError> {
    let mut out = String::new();
    let res = (|| -> Result<(), CredentialsHostError> {
        match edit {
            DocumentEdit::SetRef { key, value } => {
                push_spaces(&mut out, indent, max_bytes, location)?;
                if let Some(raw_key) = preserved_raw_key {
                    push_checked(&mut out, raw_key, max_bytes, location)?;
                } else {
                    render_yaml_key(key, max_bytes, &mut out, location)?;
                }
                push_checked(&mut out, ": ", max_bytes, location)?;
                render_yaml_double_quoted_str(value, max_bytes, &mut out, location)?;
                if let Some(comment) = preserved_inline_comment {
                    push_checked(&mut out, comment, max_bytes, location)?;
                }
                push_checked(&mut out, eol, max_bytes, location)?;
                Ok(())
            }
            DocumentEdit::SetRecord { key, value } => {
                // Records are rendered wholesale matching upstream `renderRecord`
                // (`index.ts:558-566`), reusing `secret::render_map_entry` at depth 2
                // (root=1, record=2).
                if max_depth < 2 {
                    return Err(CredentialsHostError::new(
                        CredentialsHostErrorCode::LimitExceeded,
                        "YAML max_depth >= 2",
                        format!("max_depth={max_depth}"),
                        location,
                        "configure max_depth >= 2 for credentials records",
                    ));
                }
                if let Some(raw_key) = preserved_raw_key {
                    // Render using `render_map_entry`, then preserve exact raw key spelling
                    // on the first line when the key already existed.
                    let mut tmp = String::new();
                    let render_res = render_map_entry(
                        key, value, indent, 2, max_depth, max_bytes, &mut tmp, location,
                    );
                    if let Err(err) = render_res {
                        overwrite_string_best_effort(tmp);
                        return Err(err);
                    }
                    // Replace only the key prefix on the first line (`<indent><key>:\n...`)
                    // when the key already existed.
                    let first_colon = tmp.get(indent..).and_then(|s| s.find(":\n"));
                    let normalized = if let Some(rel_colon) = first_colon {
                        let colon_abs = indent.saturating_add(rel_colon);
                        let mut patched = String::new();
                        let patch_res = (|| -> Result<(), CredentialsHostError> {
                            push_spaces(&mut patched, indent, max_bytes, location)?;
                            push_checked(&mut patched, raw_key, max_bytes, location)?;
                            push_checked(&mut patched, &tmp[colon_abs..], max_bytes, location)
                        })();
                        overwrite_string_best_effort(tmp);
                        if let Err(err) = patch_res {
                            overwrite_string_best_effort(patched);
                            return Err(err);
                        }
                        patched
                    } else {
                        tmp
                    };
                    let eol_res = push_with_eol(&mut out, &normalized, eol, max_bytes, location);
                    overwrite_string_best_effort(normalized);
                    eol_res
                } else {
                    let mut tmp = String::new();
                    let render_res = render_map_entry(
                        key, value, indent, 2, max_depth, max_bytes, &mut tmp, location,
                    );
                    if let Err(err) = render_res {
                        overwrite_string_best_effort(tmp);
                        return Err(err);
                    }
                    let eol_res = push_with_eol(&mut out, &tmp, eol, max_bytes, location);
                    overwrite_string_best_effort(tmp);
                    eol_res
                }
            }
            DocumentEdit::DeleteRef { .. } | DocumentEdit::DeleteRecord { .. } => Ok(()),
        }
    })();

    if let Err(err) = res {
        overwrite_string_best_effort(out);
        return Err(err);
    }
    Ok(out)
}

fn push_with_eol(
    out: &mut String,
    lf_text: &str,
    eol: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if eol == "\n" {
        return push_checked(out, lf_text, max_bytes, location);
    }
    for segment in lf_text.split_inclusive('\n') {
        if let Some(without_lf) = segment.strip_suffix('\n') {
            push_checked(out, without_lf, max_bytes, location)?;
            push_checked(out, eol, max_bytes, location)?;
        } else {
            push_checked(out, segment, max_bytes, location)?;
        }
    }
    Ok(())
}

fn assemble_document(
    lines: &[RawLine<'_>],
    replacements: Vec<LineReplacement>,
    eol: &str,
    max_bytes: usize,
    location: &'static str,
) -> Result<String, CredentialsHostError> {
    let mut out = String::new();
    let mut cursor = 0usize;

    let res = (|| -> Result<(), CredentialsHostError> {
        for rep in &replacements {
            for line in &lines[cursor..rep.start] {
                push_checked(&mut out, line.raw, max_bytes, location)?;
            }
            if !rep.text.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    push_checked(&mut out, eol, max_bytes, location)?;
                }
                push_checked(&mut out, &rep.text, max_bytes, location)?;
            }
            cursor = rep.end;
        }
        if cursor < lines.len() {
            if !out.is_empty() && !out.ends_with('\n') {
                push_checked(&mut out, eol, max_bytes, location)?;
            }
            for line in &lines[cursor..] {
                push_checked(&mut out, line.raw, max_bytes, location)?;
            }
        }
        if !out.is_empty() && !out.ends_with('\n') {
            push_checked(&mut out, eol, max_bytes, location)?;
        }
        Ok(())
    })();

    for rep in replacements {
        overwrite_string_best_effort(rep.text);
    }

    if let Err(err) = res {
        overwrite_string_best_effort(out);
        return Err(err);
    }
    Ok(out)
}

fn split_raw_lines<'a>(
    text: &'a str,
    max_lines: usize,
    location: &'static str,
) -> Result<Result<Vec<RawLine<'a>>, YamlEditFallbackReason>, CredentialsHostError> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        let mut end = start;
        while end < bytes.len() && bytes[end] != b'\n' {
            end = end.saturating_add(1);
        }
        let next_start = if end < bytes.len() {
            end.saturating_add(1)
        } else {
            end
        };
        let raw = &text[start..next_start];
        let content = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if content.contains('\r') {
            return Ok(Err(YamlEditFallbackReason::UnsupportedLineEnding));
        }
        let next_count = lines.len().checked_add(1).ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credentials document line count <= {max_lines}"),
                "line_count=overflow",
                location,
                "reduce credentials document line count within MAX_EDIT_LINES",
            )
        })?;
        if next_count > max_lines {
            return Err(CredentialsHostError::new(
                CredentialsHostErrorCode::LimitExceeded,
                format!("credentials document line count <= {max_lines}"),
                format!("line_count={next_count}"),
                location,
                "reduce credentials document line count within MAX_EDIT_LINES",
            ));
        }
        lines.push(RawLine { raw, content });
        start = next_start;
    }
    Ok(Ok(lines))
}

fn detect_eol(lines: &[RawLine<'_>]) -> &'static str {
    if lines.iter().any(|l| l.raw.ends_with("\r\n")) {
        "\r\n"
    } else {
        "\n"
    }
}

fn is_blank(content: &str) -> bool {
    content.bytes().all(|b| b == b' ' || b == b'\t')
}

fn line_indent(content: &str) -> Result<usize, YamlEditFallbackReason> {
    let spaces = content.bytes().take_while(|&b| b == b' ').count();
    if content.as_bytes().get(spaces) == Some(&b'\t') && !is_blank(content) {
        return Err(YamlEditFallbackReason::TabIndentation);
    }
    Ok(spaces)
}

fn is_comment_line(content: &str) -> bool {
    let spaces = content.bytes().take_while(|&b| b == b' ').count();
    content.as_bytes().get(spaces) == Some(&b'#')
}

fn is_blank_or_comment(content: &str) -> bool {
    is_blank(content) || is_comment_line(content)
}

fn is_document_marker(content: &str) -> bool {
    for marker in ["---", "..."] {
        if let Some(rest) = content.strip_prefix(marker) {
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                return true;
            }
        }
    }
    false
}

/// Whole-document lexical safety scan detecting directives, document markers,
/// tab indentation, anchors/aliases, YAML tags, explicit keys, unclosed quotes,
/// multi-line flow collections, and unsupported block scalar headers.
fn scan_document_safety(lines: &[RawLine<'_>]) -> Result<(), YamlEditFallbackReason> {
    let mut in_block_scalar: Option<usize> = None;

    for line in lines {
        let content = line.content;
        if content.starts_with('%') || is_document_marker(content) {
            return Err(YamlEditFallbackReason::DocumentDirectiveOrMarker);
        }

        if let Some(header_indent) = in_block_scalar {
            if is_blank(content) {
                continue;
            }
            let raw_spaces = content.bytes().take_while(|&b| b == b' ').count();
            if raw_spaces > header_indent {
                // Literal block scalar content line.
                continue;
            }
            in_block_scalar = None;
        }

        if is_blank(content) {
            continue;
        }

        let ind = line_indent(content)?;
        let rest = &content[ind..];
        if rest.starts_with('#') {
            continue;
        }

        if let Some(after_q) = rest.strip_prefix('?') {
            if after_q.is_empty() || after_q.starts_with(' ') || after_q.starts_with('\t') {
                return Err(YamlEditFallbackReason::ExplicitMappingKey);
            }
        }

        if ind == 0 && (rest.starts_with('{') || rest.starts_with('[')) {
            return Err(YamlEditFallbackReason::FlowCollection);
        }

        scan_line_tokens(rest)?;

        // Detect safe vs unsafe block scalar headers on mapping or sequence lines.
        if let Some(after_delim) = find_value_after_colon_or_dash(rest) {
            let trimmed = after_delim.trim_start_matches([' ', '\t']);
            if trimmed.starts_with('|') || trimmed.starts_with('>') {
                if is_safe_block_scalar_header(trimmed) {
                    in_block_scalar = Some(ind);
                } else {
                    return Err(YamlEditFallbackReason::MultilineScalar);
                }
            }
        }
    }

    Ok(())
}

/// Scan a single non-comment, non-block-scalar YAML line for anchors (`&`),
/// aliases (`*`), tags (`!`), unclosed quotes, and unbalanced flow delimiters.
fn scan_line_tokens(rest: &str) -> Result<(), YamlEditFallbackReason> {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut flow_depth = 0usize;
    let mut at_token_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'"' => {
                i = i.saturating_add(1);
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        if i.saturating_add(1) >= bytes.len() {
                            return Err(YamlEditFallbackReason::MultilineScalar);
                        }
                        i = i.saturating_add(2);
                    } else if bytes[i] == b'"' {
                        i = i.saturating_add(1);
                        closed = true;
                        break;
                    } else {
                        i = i.saturating_add(1);
                    }
                }
                if !closed {
                    return Err(YamlEditFallbackReason::MultilineScalar);
                }
                at_token_start = false;
            }
            b'\'' => {
                i = i.saturating_add(1);
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if bytes.get(i.saturating_add(1)) == Some(&b'\'') {
                            i = i.saturating_add(2);
                        } else {
                            i = i.saturating_add(1);
                            closed = true;
                            break;
                        }
                    } else {
                        i = i.saturating_add(1);
                    }
                }
                if !closed {
                    return Err(YamlEditFallbackReason::MultilineScalar);
                }
                at_token_start = false;
            }
            b'#' if i == 0 || matches!(bytes[i.saturating_sub(1)], b' ' | b'\t') => {
                break;
            }
            b'{' | b'[' => {
                flow_depth = flow_depth
                    .checked_add(1)
                    .ok_or(YamlEditFallbackReason::FlowCollection)?;
                at_token_start = true;
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                if flow_depth == 0 {
                    return Err(YamlEditFallbackReason::FlowCollection);
                }
                flow_depth = flow_depth.saturating_sub(1);
                at_token_start = false;
                i = i.saturating_add(1);
            }
            b',' if flow_depth > 0 => {
                at_token_start = true;
                i = i.saturating_add(1);
            }
            b':' => {
                let next = bytes.get(i.saturating_add(1)).copied();
                if flow_depth > 0 || matches!(next, None | Some(b' ') | Some(b'\t')) {
                    at_token_start = true;
                } else {
                    at_token_start = false;
                }
                i = i.saturating_add(1);
            }
            b'-' if at_token_start
                && matches!(
                    bytes.get(i.saturating_add(1)).copied(),
                    None | Some(b' ') | Some(b'\t')
                ) =>
            {
                at_token_start = true;
                i = i.saturating_add(1);
            }
            b' ' | b'\t' => {
                i = i.saturating_add(1);
            }
            b'&' | b'*' if at_token_start => {
                return Err(YamlEditFallbackReason::AnchorOrAlias);
            }
            b'!' if at_token_start => {
                return Err(YamlEditFallbackReason::YamlTag);
            }
            _ => {
                at_token_start = false;
                i = i.saturating_add(1);
            }
        }
    }

    if flow_depth != 0 {
        return Err(YamlEditFallbackReason::FlowCollection);
    }

    Ok(())
}

/// Find the value tail after a mapping colon (`key: <tail>`) or sequence dash
/// (`- <tail>`) on a single line, skipping quoted keys.
fn find_value_after_colon_or_dash(rest: &str) -> Option<&str> {
    if let Some(after_dash) = rest.strip_prefix('-') {
        if after_dash.is_empty() || after_dash.starts_with(' ') || after_dash.starts_with('\t') {
            return Some(after_dash);
        }
    }
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    if bytes.first() == Some(&b'"') {
        i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i = i.saturating_add(2);
            } else if bytes[i] == b'"' {
                i = i.saturating_add(1);
                break;
            } else {
                i = i.saturating_add(1);
            }
        }
    } else if bytes.first() == Some(&b'\'') {
        i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i.saturating_add(1)) == Some(&b'\'') {
                    i = i.saturating_add(2);
                } else {
                    i = i.saturating_add(1);
                    break;
                }
            } else {
                i = i.saturating_add(1);
            }
        }
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' && (i == 0 || matches!(bytes[i.saturating_sub(1)], b' ' | b'\t')) {
            return None;
        }
        if b == b':'
            && matches!(
                bytes.get(i.saturating_add(1)).copied(),
                None | Some(b' ') | Some(b'\t')
            )
        {
            return Some(&rest[i.saturating_add(1)..]);
        }
        i = i.saturating_add(1);
    }
    None
}

/// Safe block scalar headers: `|`, `|-`, `>`, `>-` (no `+` keep-chomping, no
/// explicit indentation indicator digit) followed only by optional spaces/tabs
/// and optional `# comment`.
fn is_safe_block_scalar_header(trimmed: &str) -> bool {
    let after = if let Some(r) = trimmed.strip_prefix("|-") {
        r
    } else if let Some(r) = trimmed.strip_prefix(">-") {
        r
    } else if let Some(r) = trimmed.strip_prefix('|') {
        r
    } else if let Some(r) = trimmed.strip_prefix('>') {
        r
    } else {
        return false;
    };
    if after.is_empty() {
        return true;
    }
    if !after.starts_with(' ') && !after.starts_with('\t') {
        return false;
    }
    let tail = after.trim_start_matches([' ', '\t']);
    tail.is_empty() || tail.starts_with('#')
}

fn parse_mapping_entries<'a>(
    lines: &[RawLine<'a>],
    start: usize,
    end: usize,
    base_indent: usize,
) -> Result<Vec<MappingEntry<'a>>, YamlEditFallbackReason> {
    let mut entries: Vec<MappingEntry<'a>> = Vec::new();
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut i = start;
    let mut pending_trivia_start = start;

    while i < end {
        if is_blank_or_comment(lines[i].content) {
            i = i.saturating_add(1);
            continue;
        }

        let ind = line_indent(lines[i].content)?;
        if ind != base_indent {
            return Err(if base_indent == 0 {
                YamlEditFallbackReason::NonZeroRootIndent
            } else {
                YamlEditFallbackReason::IrregularIndentation
            });
        }

        let rest = &lines[i].content[ind..];
        let (key, raw_key, value_tail) = parse_mapping_line(rest)?;

        if !seen_keys.insert(key.clone()) {
            return Err(YamlEditFallbackReason::DuplicateOrAmbiguousKey);
        }

        let last_body_line = match value_tail {
            ValueTail::BlockScalar => {
                let mut last = i;
                let mut j = i.saturating_add(1);
                while j < end {
                    if is_blank(lines[j].content) {
                        j = j.saturating_add(1);
                        continue;
                    }
                    let raw_spaces = lines[j].content.bytes().take_while(|&b| b == b' ').count();
                    if raw_spaces > base_indent {
                        last = j;
                        j = j.saturating_add(1);
                    } else {
                        break;
                    }
                }
                last
            }
            ValueTail::Empty { .. } => {
                let mut last = i;
                let mut j = i.saturating_add(1);
                let mut nested_block_scalar: Option<usize> = None;
                while j < end {
                    if is_blank(lines[j].content) {
                        j = j.saturating_add(1);
                        continue;
                    }
                    if let Some(bs_ind) = nested_block_scalar {
                        let raw_spaces =
                            lines[j].content.bytes().take_while(|&b| b == b' ').count();
                        if raw_spaces > bs_ind {
                            last = j;
                            j = j.saturating_add(1);
                            continue;
                        }
                        nested_block_scalar = None;
                    }
                    let child_ind = line_indent(lines[j].content)?;
                    if child_ind > base_indent {
                        let child_rest = &lines[j].content[child_ind..];
                        if !child_rest.starts_with('#') {
                            if let Some(after) = find_value_after_colon_or_dash(child_rest) {
                                let trimmed = after.trim_start_matches([' ', '\t']);
                                if trimmed.starts_with('|') || trimmed.starts_with('>') {
                                    if is_safe_block_scalar_header(trimmed) {
                                        nested_block_scalar = Some(child_ind);
                                    } else {
                                        return Err(YamlEditFallbackReason::MultilineScalar);
                                    }
                                }
                            }
                        }
                        last = j;
                        j = j.saturating_add(1);
                    } else {
                        break;
                    }
                }
                last
            }
            ValueTail::InlineScalar { .. } | ValueTail::EmptyFlowMap { .. } | ValueTail::Flow => {
                // If any subsequent non-blank, non-comment line is indented deeper
                // than this entry, it is a multi-line scalar continuation -> fail closed.
                let mut j = i.saturating_add(1);
                while j < end {
                    if is_blank_or_comment(lines[j].content) {
                        j = j.saturating_add(1);
                        continue;
                    }
                    let next_ind = line_indent(lines[j].content)?;
                    if next_ind > base_indent {
                        return Err(YamlEditFallbackReason::MultilineScalar);
                    }
                    break;
                }
                i
            }
        };

        let body_end = last_body_line.saturating_add(1);
        entries.push(MappingEntry {
            trivia_start: pending_trivia_start,
            key_line: i,
            body_end,
            key,
            raw_key,
            value_tail,
        });
        i = body_end;
        pending_trivia_start = body_end;
    }

    Ok(entries)
}

fn parse_mapping_line(rest: &str) -> Result<(String, &str, ValueTail<'_>), YamlEditFallbackReason> {
    let bytes = rest.as_bytes();
    let (decoded_key, raw_key, after_key_idx) = match bytes.first().copied() {
        Some(b'"') => parse_double_quoted_key(rest)?,
        Some(b'\'') => parse_single_quoted_key(rest)?,
        Some(_) => parse_plain_key(rest)?,
        None => return Err(YamlEditFallbackReason::MalformedMappingLine),
    };

    let after_key = &rest[after_key_idx..];
    let ws = after_key
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let colon_slice = &after_key[ws..];
    let Some(after_colon) = colon_slice.strip_prefix(':') else {
        return Err(YamlEditFallbackReason::MalformedMappingLine);
    };
    if !after_colon.is_empty() && !after_colon.starts_with(' ') && !after_colon.starts_with('\t') {
        return Err(YamlEditFallbackReason::MalformedMappingLine);
    }

    let value_tail = classify_value_tail(after_colon)?;
    Ok((decoded_key, raw_key, value_tail))
}

fn parse_double_quoted_key(rest: &str) -> Result<(String, &str, usize), YamlEditFallbackReason> {
    let bytes = rest.as_bytes();
    let mut i = 1usize;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let end = i.saturating_add(1);
                return Ok((out, &rest[..end], end));
            }
            b'\\' => {
                i = i.saturating_add(1);
                let Some(&esc) = bytes.get(i) else {
                    return Err(YamlEditFallbackReason::MultilineScalar);
                };
                match esc {
                    b'"' => {
                        out.push('"');
                        i = i.saturating_add(1);
                    }
                    b'\\' => {
                        out.push('\\');
                        i = i.saturating_add(1);
                    }
                    b'/' => {
                        out.push('/');
                        i = i.saturating_add(1);
                    }
                    b'0' => {
                        out.push('\0');
                        i = i.saturating_add(1);
                    }
                    b'a' => {
                        out.push('\x07');
                        i = i.saturating_add(1);
                    }
                    b'b' => {
                        out.push('\x08');
                        i = i.saturating_add(1);
                    }
                    b't' | b'\t' => {
                        out.push('\t');
                        i = i.saturating_add(1);
                    }
                    b'n' => {
                        out.push('\n');
                        i = i.saturating_add(1);
                    }
                    b'v' => {
                        out.push('\x0b');
                        i = i.saturating_add(1);
                    }
                    b'f' => {
                        out.push('\x0c');
                        i = i.saturating_add(1);
                    }
                    b'r' => {
                        out.push('\r');
                        i = i.saturating_add(1);
                    }
                    b'e' => {
                        out.push('\x1b');
                        i = i.saturating_add(1);
                    }
                    b' ' => {
                        out.push(' ');
                        i = i.saturating_add(1);
                    }
                    b'x' => {
                        let ch = parse_hex_escape(rest, i.saturating_add(1), 2)?;
                        out.push(ch);
                        i = i.saturating_add(3);
                    }
                    b'u' => {
                        let ch = parse_hex_escape(rest, i.saturating_add(1), 4)?;
                        out.push(ch);
                        i = i.saturating_add(5);
                    }
                    b'U' => {
                        let ch = parse_hex_escape(rest, i.saturating_add(1), 8)?;
                        out.push(ch);
                        i = i.saturating_add(9);
                    }
                    _ => return Err(YamlEditFallbackReason::ComplexKeySyntax),
                }
            }
            _ => {
                let ch = rest[i..]
                    .chars()
                    .next()
                    .ok_or(YamlEditFallbackReason::ComplexKeySyntax)?;
                out.push(ch);
                i = i.saturating_add(ch.len_utf8());
            }
        }
    }
    Err(YamlEditFallbackReason::MultilineScalar)
}

fn parse_hex_escape(
    s: &str,
    start: usize,
    digits: usize,
) -> Result<char, YamlEditFallbackReason> {
    let end = start
        .checked_add(digits)
        .ok_or(YamlEditFallbackReason::ComplexKeySyntax)?;
    let hex = s
        .get(start..end)
        .ok_or(YamlEditFallbackReason::ComplexKeySyntax)?;
    let code = u32::from_str_radix(hex, 16).map_err(|_| YamlEditFallbackReason::ComplexKeySyntax)?;
    char::from_u32(code).ok_or(YamlEditFallbackReason::ComplexKeySyntax)
}

fn parse_single_quoted_key(rest: &str) -> Result<(String, &str, usize), YamlEditFallbackReason> {
    let bytes = rest.as_bytes();
    let mut i = 1usize;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if bytes.get(i.saturating_add(1)) == Some(&b'\'') {
                out.push('\'');
                i = i.saturating_add(2);
            } else {
                let end = i.saturating_add(1);
                return Ok((out, &rest[..end], end));
            }
        } else {
            let ch = rest[i..]
                .chars()
                .next()
                .ok_or(YamlEditFallbackReason::ComplexKeySyntax)?;
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        }
    }
    Err(YamlEditFallbackReason::MultilineScalar)
}

fn parse_plain_key(rest: &str) -> Result<(String, &str, usize), YamlEditFallbackReason> {
    let bytes = rest.as_bytes();
    let mut colon_pos: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' && (i == 0 || matches!(bytes[i.saturating_sub(1)], b' ' | b'\t')) {
            break;
        }
        if b == b':'
            && matches!(
                bytes.get(i.saturating_add(1)).copied(),
                None | Some(b' ') | Some(b'\t')
            )
        {
            colon_pos = Some(i);
            break;
        }
        i = i.saturating_add(1);
    }
    let Some(cpos) = colon_pos else {
        return Err(YamlEditFallbackReason::MalformedMappingLine);
    };
    let raw_trimmed = rest[..cpos].trim_end_matches([' ', '\t']);
    if raw_trimmed.is_empty() {
        return Err(YamlEditFallbackReason::MalformedMappingLine);
    }
    // Plain keys starting with YAML flow/indicator syntax are rejected fail-closed.
    if matches!(
        raw_trimmed.as_bytes().first().copied(),
        Some(
            b'{' | b'}' | b'[' | b']' | b',' | b'&' | b'*' | b'!' | b'|' | b'>' | b'%' | b'@'
                | b'`'
        )
    ) {
        return Err(YamlEditFallbackReason::ComplexKeySyntax);
    }
    if matches!(
        raw_trimmed.as_bytes().first().copied(),
        Some(b'-' | b'?' | b':')
    ) && matches!(
        raw_trimmed.as_bytes().get(1).copied(),
        None | Some(b' ') | Some(b'\t')
    ) {
        return Err(YamlEditFallbackReason::ComplexKeySyntax);
    }
    Ok((raw_trimmed.to_string(), raw_trimmed, cpos))
}

fn classify_value_tail(after_colon: &str) -> Result<ValueTail<'_>, YamlEditFallbackReason> {
    let lead_ws = after_colon
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let val = &after_colon[lead_ws..];

    if val.is_empty() {
        return Ok(ValueTail::Empty {
            inline_comment: None,
        });
    }
    if val.starts_with('#') {
        return Ok(ValueTail::Empty {
            inline_comment: Some(after_colon),
        });
    }

    match val.as_bytes()[0] {
        b'{' => {
            if let Some(after_open) = val.strip_prefix('{') {
                let inner_ws = after_open
                    .bytes()
                    .take_while(|&b| b == b' ' || b == b'\t')
                    .count();
                if let Some(after_close) = after_open[inner_ws..].strip_prefix('}') {
                    let tail_ws = after_close
                        .bytes()
                        .take_while(|&b| b == b' ' || b == b'\t')
                        .count();
                    let rem = &after_close[tail_ws..];
                    if rem.is_empty() {
                        return Ok(ValueTail::EmptyFlowMap {
                            inline_comment: None,
                        });
                    }
                    if rem.starts_with('#') && tail_ws > 0 {
                        return Ok(ValueTail::EmptyFlowMap {
                            inline_comment: Some(after_close),
                        });
                    }
                }
            }
            Ok(ValueTail::Flow)
        }
        b'[' => Ok(ValueTail::Flow),
        b'|' | b'>' => {
            if is_safe_block_scalar_header(val) {
                Ok(ValueTail::BlockScalar)
            } else {
                Err(YamlEditFallbackReason::MultilineScalar)
            }
        }
        b'"' => {
            let bytes = val.as_bytes();
            let mut i = 1usize;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = i.saturating_add(2);
                } else if bytes[i] == b'"' {
                    let after_q = &val[i.saturating_add(1)..];
                    let inline_comment = parse_trailing_comment_only(after_q)?;
                    return Ok(ValueTail::InlineScalar { inline_comment });
                } else {
                    i = i.saturating_add(1);
                }
            }
            Err(YamlEditFallbackReason::MultilineScalar)
        }
        b'\'' => {
            let bytes = val.as_bytes();
            let mut i = 1usize;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i.saturating_add(1)) == Some(&b'\'') {
                        i = i.saturating_add(2);
                    } else {
                        let after_q = &val[i.saturating_add(1)..];
                        let inline_comment = parse_trailing_comment_only(after_q)?;
                        return Ok(ValueTail::InlineScalar { inline_comment });
                    }
                } else {
                    i = i.saturating_add(1);
                }
            }
            Err(YamlEditFallbackReason::MultilineScalar)
        }
        _ => {
            // Plain scalar: optional inline `# comment` preceded by whitespace.
            let bytes = val.as_bytes();
            let mut comment_start: Option<usize> = None;
            for idx in 1..bytes.len() {
                if bytes[idx] == b'#' && matches!(bytes[idx.saturating_sub(1)], b' ' | b'\t') {
                    // Back up to include the separating whitespace before `#`.
                    let mut ws_start = idx;
                    while ws_start > 0 && matches!(bytes[ws_start.saturating_sub(1)], b' ' | b'\t')
                    {
                        ws_start = ws_start.saturating_sub(1);
                    }
                    comment_start = Some(ws_start);
                    break;
                }
            }
            let inline_comment = comment_start.map(|pos| &val[pos..]);
            Ok(ValueTail::InlineScalar { inline_comment })
        }
    }
}

fn parse_trailing_comment_only(after_q: &str) -> Result<Option<&str>, YamlEditFallbackReason> {
    if after_q.is_empty() {
        return Ok(None);
    }
    let ws = after_q
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let rem = &after_q[ws..];
    if rem.is_empty() {
        return Ok(None);
    }
    if rem.starts_with('#') && ws > 0 {
        return Ok(Some(after_q));
    }
    Err(YamlEditFallbackReason::ComplexValueSyntax)
}

fn section_scalar_token(line: &str) -> Option<&str> {
    let after = find_value_after_colon_or_dash(line)?;
    let trimmed = after.trim_start_matches([' ', '\t']);
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    for idx in 0..bytes.len() {
        if bytes[idx] == b'#' && (idx == 0 || matches!(bytes[idx.saturating_sub(1)], b' ' | b'\t'))
        {
            end = idx;
            break;
        }
    }
    Some(trimmed[..end].trim_end_matches([' ', '\t']))
}

fn push_spaces(
    out: &mut String,
    count: usize,
    max_bytes: usize,
    location: &'static str,
) -> Result<(), CredentialsHostError> {
    if count == 0 {
        return Ok(());
    }
    let next_len = out.len().checked_add(count).ok_or_else(|| {
        CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            "rendered_bytes=overflow",
            location,
            "reduce credentials document size within max_document_bytes",
        )
    })?;
    if next_len > max_bytes {
        return Err(CredentialsHostError::new(
            CredentialsHostErrorCode::LimitExceeded,
            format!("rendered credentials document <= {max_bytes} bytes"),
            format!("rendered_bytes>{max_bytes}"),
            location,
            "reduce credentials document size within max_document_bytes",
        ));
    }
    out.reserve(count);
    for _ in 0..count {
        out.push(' ');
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn edit_ok(text: &str, edit: DocumentEdit<'_>) -> String {
        match apply_comment_preserving_edit(text, edit, 32, 65_536, "unit-test").unwrap() {
            CommentPreservingOutcome::Edited(out) => out,
            CommentPreservingOutcome::Fallback(reason) => {
                panic!("expected Edited, got Fallback({reason:?})")
            }
        }
    }

    fn edit_fallback(text: &str, edit: DocumentEdit<'_>) -> YamlEditFallbackReason {
        match apply_comment_preserving_edit(text, edit, 32, 65_536, "unit-test").unwrap() {
            CommentPreservingOutcome::Fallback(reason) => reason,
            CommentPreservingOutcome::Edited(out) => {
                panic!("expected Fallback, got Edited({out:?})")
            }
        }
    }

    #[test]
    fn patches_ref_preserving_comments_blanks_quotes_bigints_and_foreign_keys() {
        let input = concat!(
            "# top header\n",
            "version: 0x1 # schema\n",
            "GITLAB_TOKEN: 'glpat-keep'\n",
            "ACCOUNT_ID: 9007199254740993\n",
            "refs:\n",
            "  # deployment notes\n",
            "  DSH_CRED_OTHER: keep\n",
            "\n",
            "  # the one under edit\n",
            "  DSH_CRED_TEST: old # rotate\n",
        );
        let out = edit_ok(
            input,
            DocumentEdit::SetRef {
                key: "DSH_CRED_TEST",
                value: "new value!",
            },
        );
        assert_eq!(
            out,
            concat!(
                "# top header\n",
                "version: 1 # schema\n",
                "GITLAB_TOKEN: 'glpat-keep'\n",
                "ACCOUNT_ID: 9007199254740993\n",
                "refs:\n",
                "  # deployment notes\n",
                "  DSH_CRED_OTHER: keep\n",
                "\n",
                "  # the one under edit\n",
                "  DSH_CRED_TEST: \"new value!\" # rotate\n",
            )
        );
    }

    #[test]
    fn delete_first_ref_drops_leading_comment_and_empty_section_leaves_no_orphans() {
        let two = concat!(
            "version: 1\n",
            "refs:\n",
            "  # about the doomed one\n",
            "  DSH_CRED_TEST: gone\n",
            "  # about the survivor\n",
            "  DSH_CRED_OTHER: stays\n",
        );
        let after_first = edit_ok(two, DocumentEdit::DeleteRef { key: "DSH_CRED_TEST" });
        assert_eq!(
            after_first,
            concat!(
                "version: 1\n",
                "refs:\n",
                "  # about the survivor\n",
                "  DSH_CRED_OTHER: stays\n",
            )
        );

        let after_last = edit_ok(
            &after_first,
            DocumentEdit::DeleteRef {
                key: "DSH_CRED_OTHER",
            },
        );
        assert_eq!(after_last, "version: 1\nrefs: {}\n");
    }

    #[test]
    fn delete_later_record_keeps_first_record_annotation() {
        let input = concat!(
            "version: 1\n",
            "records:\n",
            "  # the one to keep\n",
            "  llm-pi-ai/openai-codex:\n",
            "    kind: grant\n",
            "    payload: 1\n",
            "  llm-pi-ai/amazon-bedrock:\n",
            "    kind: api-key\n",
        );
        let out = edit_ok(
            input,
            DocumentEdit::DeleteRecord {
                key: "llm-pi-ai/amazon-bedrock",
            },
        );
        assert_eq!(
            out,
            concat!(
                "version: 1\n",
                "records:\n",
                "  # the one to keep\n",
                "  llm-pi-ai/openai-codex:\n",
                "    kind: grant\n",
                "    payload: 1\n",
            )
        );
    }

    #[test]
    fn preserves_sibling_block_scalar_and_section_creation_order() {
        let wrapped = concat!(
            "version: 1\n",
            "refs:\n",
            "  DSH_REVIEW_WRAPPED: |-\n",
            "    line1\n",
            "    line2\n",
            "  DSH_REVIEW_ALPHA: a\n",
        );
        let edited = edit_ok(
            wrapped,
            DocumentEdit::SetRef {
                key: "DSH_REVIEW_ALPHA",
                value: "b",
            },
        );
        assert_eq!(
            edited,
            concat!(
                "version: 1\n",
                "refs:\n",
                "  DSH_REVIEW_WRAPPED: |-\n",
                "    line1\n",
                "    line2\n",
                "  DSH_REVIEW_ALPHA: \"b\"\n",
            )
        );

        let records_only = concat!(
            "version: 1\n",
            "# records header\n",
            "records:\n",
            "  llm-pi-ai/codex:\n",
            "    kind: api-key\n",
        );
        let with_refs = edit_ok(
            records_only,
            DocumentEdit::SetRef {
                key: "NEW_REF",
                value: "val",
            },
        );
        assert_eq!(
            with_refs,
            concat!(
                "version: 1\n",
                "refs:\n",
                "  NEW_REF: \"val\"\n",
                "# records header\n",
                "records:\n",
                "  llm-pi-ai/codex:\n",
                "    kind: api-key\n",
            )
        );
    }

    #[test]
    fn unsafe_structures_fail_closed_to_fallback_and_limits_error() {
        assert_eq!(
            edit_fallback(
                "{\"version\":1,\"refs\":{\"A\":\"1\"}}\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::FlowCollection
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs: { A: one }\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::FlowCollection
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n  A: &anc one\n  B: *anc\n",
                DocumentEdit::SetRef {
                    key: "C",
                    value: "3",
                }
            ),
            YamlEditFallbackReason::AnchorOrAlias
        );
        assert_eq!(
            edit_fallback(
                "%YAML 1.2\n---\nversion: 1\nrefs:\n  A: one\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::DocumentDirectiveOrMarker
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n  A: \"line1\n    line2\"\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::MultilineScalar
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n  A: |+\n    line1\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::MultilineScalar
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n  A: hello\n    world\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::MultilineScalar
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n\tA: one\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::TabIndentation
        );
        assert_eq!(
            edit_fallback(
                "version: 1\nrefs:\n  A: !!str 123\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::YamlTag
        );

        assert_eq!(
            edit_fallback(
                "version: 1\nforeign_list:\n- a: 1\nrefs:\n  A: one\n",
                DocumentEdit::SetRef {
                    key: "B",
                    value: "2",
                }
            ),
            YamlEditFallbackReason::ComplexKeySyntax
        );

        // CRLF, missing trailing newline, and quoted keyword keys survive cleanly.
        let crlf_out = edit_ok(
            "version: 1\r\nrefs:\r\n  \"null\": 'keep'\r\n  A: one",
            DocumentEdit::SetRef {
                key: "B",
                value: "two",
            },
        );
        assert_eq!(
            crlf_out,
            "version: 1\r\nrefs:\r\n  \"null\": 'keep'\r\n  A: one\r\n  B: \"two\"\r\n"
        );
        let null_updated = edit_ok(
            &crlf_out,
            DocumentEdit::SetRef {
                key: "null",
                value: "rotated",
            },
        );
        assert_eq!(
            null_updated,
            "version: 1\r\nrefs:\r\n  \"null\": \"rotated\"\r\n  A: one\r\n  B: \"two\"\r\n"
        );

        // Byte limit fails closed with LimitExceeded without echoing secret.
        let secret = "FAKE_SENTINEL_LIMIT_YAML_EDIT_9988";
        let err = apply_comment_preserving_edit(
            "version: 1\nrefs:\n  A: one\n",
            DocumentEdit::SetRef {
                key: "B",
                value: secret,
            },
            16,
            36,
            "unit-test",
        )
        .unwrap_err();
        assert_eq!(err.code, CredentialsHostErrorCode::LimitExceeded);
        assert!(!format!("{err:?}").contains(secret));
        assert!(!err.to_string().contains(secret));

        // Record edit sets wholesale record while keeping sibling.
        let mut rec = BTreeMap::new();
        rec.insert("kind".to_string(), ConfigValue::String("api-key".to_string()));
        let rec_val = ConfigValue::Map(rec);
        let rec_out = edit_ok(
            "version: 1\n# rec section\nrecords: {}\n",
            DocumentEdit::SetRecord {
                key: "llm-pi-ai/bedrock",
                value: &rec_val,
            },
        );
        assert_eq!(
            rec_out,
            "version: 1\n# rec section\nrecords:\n  llm-pi-ai/bedrock:\n    kind: \"api-key\"\n"
        );
    }
}
