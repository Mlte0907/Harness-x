//! Pure patch parsing and text hunk application, independent of filesystem providers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs-patch/src/types.ts:1-54` (`PatchHunk`,
//!     `PatchOperation`, `HunkApplyFailure`, `ApplyHunksResult`)
//!   - `upstream/dsh/packages/fs/fs-patch/src/parse.ts:1-175` (`PatchParseError`,
//!     `parsePatch`: `*** Begin Patch`/`*** End Patch` markers, optional literal
//!     `<<EOF`/`<<'EOF'`/`<<"EOF"` heredoc wrapper, `*** Add File:`, `*** Delete File:`,
//!     `*** Update File:`, optional `*** Move to:`, `@@` / `@@ <context>`, space/`+`/`-`,
//!     `*** End of File`, Environment ID rejection, original 1-based line diagnostics)
//!   - `upstream/dsh/packages/fs/fs-patch/src/apply.ts:1-116` (`applyHunks`: 4-pass
//!     exact / rstrip / trim / Unicode-punctuation matcher, sequential cursor + `@@`
//!     context anchor, `NormalizeToLf` EOF tail candidate, trailing empty-line sentinel
//!     retry, non-mutating replacement pass with final LF)
//!   - `upstream/dsh/packages/fs/fs-patch/src/index.ts:1-5` (module exports)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums [`PatchOperation`],
//!     [`HunkFailureStage`], [`ApplyHunksResult`] making illegal states unrepresentable)
//!   - `docs/blood-design.md` §7 & `AGENTS.md` §6 (structured [`PatchParseError`] carrying
//!     `code`, `expected`, `found`, `location`, `fix_hint` alongside 1-based `line_number`
//!     and upstream `message`)
//! - **Own design (`own-design`)**:
//!   - Pure `std` Rust without external regex/Unicode crates; Rust `char::is_whitespace`
//!     matches Unicode `White_Space` (excluding BOM `\u{FEFF}`), matching `parse.ts:17` and
//!     `apply.ts:9`.

use std::fmt;

use harness_types::{ErrorCode, HarnessError};

const BEGIN: &str = "*** Begin Patch";
const END: &str = "*** End Patch";
const EOF: &str = "*** End of File";
const MOVE: &str = "*** Move to: ";
const ADD: &str = "*** Add File: ";
const DELETE: &str = "*** Delete File: ";
const UPDATE: &str = "*** Update File: ";
const ENVIRONMENT_ID: &str = "*** Environment ID:";

/// One contiguous update hunk (`upstream/dsh/packages/fs/fs-patch/src/types.ts:4-15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchHunk {
    /// One-based input line containing the marker or first implicit hunk line.
    pub line_number: usize,
    /// Text following `@@ `, used as a search anchor by the text matcher.
    pub context: Option<String>,
    /// Context and removed lines, without patch prefixes or line endings.
    pub old_lines: Vec<String>,
    /// Context and added lines, without patch prefixes or line endings.
    pub new_lines: Vec<String>,
    /// Whether `*** End of File` follows this hunk.
    pub is_end_of_file: bool,
}

/// Ordered file operation; a move is an [`PatchOperation::Update`] with `move_to: Some(...)`
/// (`upstream/dsh/packages/fs/fs-patch/src/types.ts:18-37`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOperation {
    Add {
        path: String,
        line_number: usize,
        /// Added lines joined with LF, including a final LF for every added line.
        content: String,
    },
    Delete {
        path: String,
        line_number: usize,
    },
    Update {
        path: String,
        line_number: usize,
        move_to: Option<String>,
        hunks: Vec<PatchHunk>,
    },
}

/// Stage at which a hunk failed to locate in the original text
/// (`upstream/dsh/packages/fs/fs-patch/src/types.ts:44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HunkFailureStage {
    /// Anchor text following `@@ `.
    Context,
    /// Context and removed lines (`oldLines`).
    OldLines,
}

impl HunkFailureStage {
    /// Exact wire string matching DSH `'context' | 'oldLines'`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::OldLines => "oldLines",
        }
    }
}

impl fmt::Display for HunkFailureStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The first hunk whose anchor or old lines could not be located in the original text
/// (`upstream/dsh/packages/fs/fs-patch/src/types.ts:40-49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HunkApplyFailure {
    /// One-based line of the failing hunk in the patch input.
    pub hunk_line_number: usize,
    /// The failed anchor or old-content search.
    pub stage: HunkFailureStage,
    /// Zero-based sequential search cursor; EOF searches override it with the tail candidate.
    pub search_start: usize,
    /// Original anchor or old lines, including any trailing empty line retried without its sentinel.
    pub pattern: Vec<String>,
}

/// Complete new text or a match failure; failures contain no partially updated text
/// (`upstream/dsh/packages/fs/fs-patch/src/types.ts:52-54`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyHunksResult {
    Ok { after: String },
    Err { failure: HunkApplyFailure },
}

impl ApplyHunksResult {
    /// Returns `true` if all hunks matched and produced complete output.
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok { .. })
    }

    /// Convert into a standard [`Result`].
    pub fn into_result(self) -> Result<String, HunkApplyFailure> {
        match self {
            Self::Ok { after } => Ok(after),
            Self::Err { failure } => Err(failure),
        }
    }
}

/// Structured syntax failure with a one-based line number in the original input,
/// including any leading blank lines or heredoc wrapper
/// (`upstream/dsh/packages/fs/fs-patch/src/parse.ts:20-25`; AGENTS §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchParseError {
    /// Stable wire code (`"PATCH_SYNTAX"`).
    pub code: &'static str,
    /// One-based line number in the original input.
    pub line_number: usize,
    /// Specific syntax violation reason (matches upstream `PatchParseError.reason`).
    pub reason: String,
    /// Exact upstream diagnostic message (`Invalid patch at line <n>: <reason>`).
    pub message: String,
    /// Expected patch syntax element.
    pub expected: String,
    /// Observed offending token or line description.
    pub found: String,
    /// Crate/module symbol and upstream parser location.
    pub location: String,
    /// Actionable fix hint for callers/agents.
    pub fix_hint: String,
}

impl PatchParseError {
    fn new(
        line_number: usize,
        reason: impl Into<String>,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: impl Into<String>,
        fix_hint: impl Into<String>,
    ) -> Self {
        let reason = reason.into();
        let message = format!("Invalid patch at line {line_number}: {reason}");
        Self {
            code: "PATCH_SYNTAX",
            line_number,
            reason,
            message,
            expected: expected.into(),
            found: found.into(),
            location: location.into(),
            fix_hint: fix_hint.into(),
        }
    }

    /// Convert into a workspace [`HarnessError`].
    pub fn to_harness_error(&self) -> HarnessError {
        HarnessError::new(
            ErrorCode::InvalidInput,
            self.expected.clone(),
            format!("[{}] {}: {}", self.code, self.message, self.found),
            self.location.clone(),
            self.fix_hint.clone(),
        )
    }
}

impl fmt::Display for PatchParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {} (expected: {}; found: {}; at: {}; hint: {})",
            self.code, self.message, self.expected, self.found, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for PatchParseError {}

#[derive(Debug, Clone)]
struct InputLine {
    text: String,
    number: usize,
}

/// Split `value` on `/\r?\n/` (matching JS `value.split(/\r?\n/u)`): every `\n` consumes
/// at most one immediately preceding `\r`, and an empty string produces one empty line.
fn split_crlf_or_lf(value: &str) -> Vec<&str> {
    let parts: Vec<&str> = value.split('\n').collect();
    let last_idx = parts.len().saturating_sub(1);
    parts
        .into_iter()
        .enumerate()
        .map(|(idx, seg)| {
            if idx < last_idx {
                seg.strip_suffix('\r').unwrap_or(seg)
            } else {
                seg
            }
        })
        .collect()
}

fn patch_lines(patch: &str) -> Result<Vec<InputLine>, PatchParseError> {
    // Rust `str::trim_start` / `str::trim` uses Unicode `White_Space` (excluding BOM `\u{FEFF}`),
    // matching `parse.ts:17,28-36,45-47`.
    let trimmed_start = patch.trim_start();
    let leading = &patch[..patch.len() - trimmed_start.len()];
    let offset = leading.bytes().filter(|&b| b == b'\n').count();
    let trimmed = patch.trim();
    let mut lines: Vec<InputLine> = split_crlf_or_lf(trimmed)
        .into_iter()
        .enumerate()
        .map(|(index, text)| InputLine {
            text: text.to_owned(),
            number: offset + index + 1,
        })
        .collect();

    if lines.len() >= 4 {
        let first_text = lines[0].text.as_str();
        let last_text = lines[lines.len() - 1].text.as_str();
        if matches!(first_text, "<<EOF" | "<<'EOF'" | "<<\"EOF\"") && last_text.ends_with("EOF") {
            lines = lines[1..lines.len() - 1].to_vec();
        }
    }

    let start = &lines[0];
    let end = &lines[lines.len() - 1];
    if start.text.trim() != BEGIN {
        return Err(PatchParseError::new(
            start.number,
            format!("Expected '{BEGIN}'"),
            format!("'{BEGIN}' header line"),
            format!("line {}: {:?}", start.number, start.text),
            "harness-fs::fs_patch::patch_lines (dsh fs-patch/src/parse.ts:56-58)",
            "start the patch with `*** Begin Patch` on its own line",
        ));
    }
    if end.text.trim() != END {
        return Err(PatchParseError::new(
            end.number,
            format!("Expected '{END}'"),
            format!("'{END}' trailer line"),
            format!("line {}: {:?}", end.number, end.text),
            "harness-fs::fs_patch::patch_lines (dsh fs-patch/src/parse.ts:59-61)",
            "terminate the patch with `*** End Patch` on its own line",
        ));
    }

    // Codex joins Rust `str::lines` output, then its streaming parser strips a trailing CR
    // before LF again (`parse.ts:62-64`).
    let last_idx = lines.len().saturating_sub(1);
    for (index, line) in lines.iter_mut().enumerate() {
        if index < last_idx {
            if let Some(stripped) = line.text.strip_suffix('\r') {
                line.text = stripped.to_owned();
            }
        }
    }
    Ok(lines)
}

fn empty_hunk(hunk: &PatchHunk) -> bool {
    hunk.old_lines.is_empty() && hunk.new_lines.is_empty()
}

fn ensure_update(
    operation: Option<&PatchOperation>,
    line_number: usize,
) -> Result<(), PatchParseError> {
    let Some(PatchOperation::Update {
        path,
        line_number: op_line,
        hunks,
        ..
    }) = operation
    else {
        return Ok(());
    };
    let Some(last) = hunks.last() else {
        return Err(PatchParseError::new(
            *op_line,
            format!("Update for '{path}' requires at least one hunk"),
            "at least one hunk under '*** Update File:'",
            format!("update for '{path}' ended with 0 hunks"),
            "harness-fs::fs_patch::ensure_update (dsh fs-patch/src/parse.ts:74-76)",
            "add at least one hunk with context (' '), added ('+'), or removed ('-') lines",
        ));
    };
    if empty_hunk(last) {
        return Err(PatchParseError::new(
            line_number,
            "Update hunk must contain context, added, or removed lines",
            "at least one context, '+', or '-' line inside hunk",
            format!("empty hunk ending at line {line_number}"),
            "harness-fs::fs_patch::ensure_update (dsh fs-patch/src/parse.ts:77-79)",
            "include context, added, or removed lines after `@@`",
        ));
    }
    Ok(())
}

fn new_hunk(line_number: usize) -> PatchHunk {
    PatchHunk {
        line_number,
        context: None,
        old_lines: Vec::new(),
        new_lines: Vec::new(),
        is_end_of_file: false,
    }
}

fn read_update(
    move_to: &mut Option<String>,
    hunks: &mut Vec<PatchHunk>,
    line: &InputLine,
) -> Result<(), PatchParseError> {
    let text = line.text.trim_end();
    let marker = text == "@@" || text.starts_with("@@ ");
    if hunks.last().is_some_and(|h| h.is_end_of_file) {
        if text.is_empty() {
            return Ok(());
        }
        if !marker {
            return Err(PatchParseError::new(
                line.number,
                "Expected '@@' after '*** End of File'",
                "'@@' hunk header or next file header after '*** End of File'",
                format!("line {}: {:?}", line.number, line.text),
                "harness-fs::fs_patch::read_update (dsh fs-patch/src/parse.ts:91-94)",
                "start a new hunk with `@@` or end the file section after `*** End of File`",
            ));
        }
    }
    if hunks.is_empty() && move_to.is_none() {
        if let Some(dest) = text.strip_prefix(MOVE) {
            *move_to = Some(dest.to_owned());
            return Ok(());
        }
    }
    if marker {
        if hunks.last().is_some_and(empty_hunk) {
            return Err(PatchParseError::new(
                line.number,
                "Update hunk must contain context, added, or removed lines",
                "non-empty hunk before next '@@' marker",
                format!("empty hunk followed by '@@' at line {}", line.number),
                "harness-fs::fs_patch::read_update (dsh fs-patch/src/parse.ts:100-102)",
                "remove empty `@@` headers or add hunk body lines",
            ));
        }
        let mut hunk = new_hunk(line.number);
        if let Some(ctx) = text.strip_prefix("@@ ") {
            hunk.context = Some(ctx.to_owned());
        }
        hunks.push(hunk);
        return Ok(());
    }
    if text == EOF {
        if let Some(previous) = hunks.last_mut() {
            if empty_hunk(previous) {
                return Err(PatchParseError::new(
                    line.number,
                    "Update hunk must contain context, added, or removed lines",
                    "non-empty hunk before '*** End of File'",
                    format!("empty hunk before '*** End of File' at line {}", line.number),
                    "harness-fs::fs_patch::read_update (dsh fs-patch/src/parse.ts:110-112)",
                    "add context, '+', or '-' lines before `*** End of File`",
                ));
            }
            previous.is_end_of_file = true;
        }
        return Ok(());
    }
    let first_byte = line.text.as_bytes().first().copied();
    if !line.text.is_empty() && !matches!(first_byte, Some(b' ' | b'+' | b'-')) {
        return Err(PatchParseError::new(
            line.number,
            "Expected a context (' '), added ('+'), removed ('-') line, or '@@'",
            "line starting with ' ', '+', '-', '@@', or empty context line",
            format!("line {}: {:?}", line.number, line.text),
            "harness-fs::fs_patch::read_update (dsh fs-patch/src/parse.ts:118-120)",
            "prefix context lines with a space, added lines with '+', and removed lines with '-'",
        ));
    }
    if hunks.is_empty() {
        hunks.push(new_hunk(line.number));
    }
    let hunk = hunks.last_mut().expect("hunks is non-empty");
    let content = if line.text.is_empty() {
        ""
    } else {
        // First byte is ASCII (' ', '+', or '-'), so byte index 1 is always a UTF-8 boundary.
        &line.text[1..]
    };
    match first_byte {
        Some(b'+') => hunk.new_lines.push(content.to_owned()),
        Some(b'-') => hunk.old_lines.push(content.to_owned()),
        _ => {
            hunk.old_lines.push(content.to_owned());
            hunk.new_lines.push(content.to_owned());
        }
    }
    Ok(())
}

/// Parse a complete Codex-style patch without reading or modifying files
/// (`upstream/dsh/packages/fs/fs-patch/src/parse.ts:138-175`).
///
/// Accepts optional literal `<<EOF`, `<<'EOF'`, or `<<"EOF"` heredoc wrapping.
/// An empty patch (`*** Begin Patch\n*** End Patch`) returns an empty `Vec`.
pub fn parse_patch(patch: &str) -> Result<Vec<PatchOperation>, PatchParseError> {
    let lines = patch_lines(patch)?;
    let mut operations: Vec<PatchOperation> = Vec::new();
    let mut ended = false;
    let last_slice_idx = lines.len().saturating_sub(2);

    for (slice_idx, line) in lines[1..].iter().enumerate() {
        let is_last = slice_idx == last_slice_idx;
        let in_update = matches!(operations.last(), Some(PatchOperation::Update { .. }));
        // The final marker is trimmed even in update mode (`parse.ts:144`).
        let header = if in_update && !is_last {
            line.text.trim_end()
        } else {
            line.text.trim()
        };

        if ended && !is_last {
            if !line.text.trim().is_empty() {
                return Err(PatchParseError::new(
                    line.number,
                    format!("Unexpected content after '{END}'"),
                    format!("end of patch after '{END}'"),
                    format!("line {}: {:?}", line.number, line.text),
                    "harness-fs::fs_patch::parse_patch (dsh fs-patch/src/parse.ts:145-148)",
                    "remove trailing non-whitespace lines after `*** End Patch`",
                ));
            }
            continue;
        }

        if header == END {
            ensure_update(operations.last(), line.number)?;
            ended = true;
        } else if let Some(path) = header.strip_prefix(ADD) {
            ensure_update(operations.last(), line.number)?;
            operations.push(PatchOperation::Add {
                path: path.to_owned(),
                line_number: line.number,
                content: String::new(),
            });
        } else if let Some(path) = header.strip_prefix(DELETE) {
            ensure_update(operations.last(), line.number)?;
            operations.push(PatchOperation::Delete {
                path: path.to_owned(),
                line_number: line.number,
            });
        } else if let Some(path) = header.strip_prefix(UPDATE) {
            ensure_update(operations.last(), line.number)?;
            operations.push(PatchOperation::Update {
                path: path.to_owned(),
                line_number: line.number,
                move_to: None,
                hunks: Vec::new(),
            });
        } else if operations.is_empty() && header.starts_with(ENVIRONMENT_ID) {
            return Err(PatchParseError::new(
                line.number,
                "Environment ID headers are unsupported; the caller selects the filesystem provider",
                "Add File, Delete File, or Update File header",
                format!("unsupported Environment ID header at line {}", line.number),
                "harness-fs::fs_patch::parse_patch (dsh fs-patch/src/parse.ts:162-164)",
                "remove the `*** Environment ID:` header",
            ));
        } else if let Some(PatchOperation::Add { content, .. }) = operations.last_mut() {
            if let Some(added) = line.text.strip_prefix('+') {
                content.push_str(added);
                content.push('\n');
            } else {
                return Err(PatchParseError::new(
                    line.number,
                    "Expected an Add File, Delete File, or Update File header; added content must start with +",
                    "line starting with '+' or a new file header",
                    format!("line {}: {:?}", line.number, line.text),
                    "harness-fs::fs_patch::parse_patch (dsh fs-patch/src/parse.ts:169-171)",
                    "prefix every added line with '+' or begin a new file operation header",
                ));
            }
        } else if let Some(PatchOperation::Update { move_to, hunks, .. }) = operations.last_mut() {
            read_update(move_to, hunks, line)?;
        } else {
            return Err(PatchParseError::new(
                line.number,
                "Expected an Add File, Delete File, or Update File header; added content must start with +",
                "'*** Add File:', '*** Delete File:', or '*** Update File:' header",
                format!("line {}: {:?}", line.number, line.text),
                "harness-fs::fs_patch::parse_patch (dsh fs-patch/src/parse.ts:169-171)",
                "start each file operation with `*** Add File: <path>`, `*** Update File: <path>`, or `*** Delete File: <path>`",
            ));
        }
    }

    Ok(operations)
}

fn normalize_punctuation(value: &str) -> String {
    value
        .trim()
        .chars()
        .map(|ch| match ch {
            '\u{2010}'..='\u{2015}' | '\u{2212}' => '-',
            '\u{2018}'..='\u{201B}' => '\'',
            '\u{201C}'..='\u{201F}' => '"',
            '\u{00A0}' | '\u{2002}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => ' ',
            other => other,
        })
        .collect()
}

#[derive(Clone, Copy)]
enum MatchPass {
    Exact,
    TrimEnd,
    TrimBoth,
    Punctuation,
}

const MATCH_PASSES: [MatchPass; 4] = [
    MatchPass::Exact,
    MatchPass::TrimEnd,
    MatchPass::TrimBoth,
    MatchPass::Punctuation,
];

fn line_matches(pass: MatchPass, candidate: &str, expected: &str) -> bool {
    match pass {
        MatchPass::Exact => candidate == expected,
        MatchPass::TrimEnd => candidate.trim_end() == expected,
        MatchPass::TrimBoth => candidate.trim() == expected,
        MatchPass::Punctuation => normalize_punctuation(candidate) == expected,
    }
}

/// Search `lines` for `pattern` using the 4 progressive normalization passes
/// (`upstream/dsh/packages/fs/fs-patch/src/apply.ts:36-49`).
///
/// `NormalizeToLf` checks only the tail candidate for EOF, even if it lies before `start`.
fn seek_sequence(
    lines: &[String],
    pattern: &[String],
    start: usize,
    eof: bool,
) -> Option<usize> {
    if pattern.is_empty() {
        return Some(start);
    }
    if pattern.len() > lines.len() {
        return None;
    }
    let last = lines.len() - pattern.len();
    let first = if eof { last } else { start };
    if first > last {
        return None;
    }

    for pass in MATCH_PASSES {
        let expected: Vec<String> = match pass {
            MatchPass::Exact => pattern.to_vec(),
            MatchPass::TrimEnd => pattern.iter().map(|s| s.trim_end().to_owned()).collect(),
            MatchPass::TrimBoth => pattern.iter().map(|s| s.trim().to_owned()).collect(),
            MatchPass::Punctuation => pattern.iter().map(|s| normalize_punctuation(s)).collect(),
        };
        for index in first..=last {
            if expected
                .iter()
                .enumerate()
                .all(|(offset, exp)| line_matches(pass, &lines[index + offset], exp))
            {
                return Some(index);
            }
        }
    }
    None
}

struct Replacement {
    start: usize,
    old_length: usize,
    new_lines: Vec<String>,
}

/// Apply parsed hunks to LF-normalized text without I/O or input mutation
/// (`upstream/dsh/packages/fs/fs-patch/src/apply.ts:65-116`).
///
/// All searches operate against the original text; a failed search returns
/// [`ApplyHunksResult::Err`] with the first unmatched hunk and no partial text.
/// Successful nonempty output always ends in LF.
pub fn apply_hunks(before: &str, hunks: &[PatchHunk]) -> ApplyHunksResult {
    let mut original: Vec<String> = before.split('\n').map(str::to_owned).collect();
    if original.last().is_some_and(String::is_empty) {
        original.pop();
    }
    let mut replacements: Vec<Replacement> = Vec::new();
    let mut line_index: usize = 0;

    for hunk in hunks {
        if let Some(ref context) = hunk.context {
            let pattern = vec![context.clone()];
            let Some(found) = seek_sequence(&original, &pattern, line_index, false) else {
                return ApplyHunksResult::Err {
                    failure: HunkApplyFailure {
                        hunk_line_number: hunk.line_number,
                        stage: HunkFailureStage::Context,
                        search_start: line_index,
                        pattern,
                    },
                };
            };
            line_index = found + 1;
        }

        if hunk.old_lines.is_empty() {
            let start = if original.last().is_some_and(String::is_empty) {
                original.len() - 1
            } else {
                original.len()
            };
            replacements.push(Replacement {
                start,
                old_length: 0,
                new_lines: hunk.new_lines.clone(),
            });
            continue;
        }

        let mut pattern: &[String] = &hunk.old_lines;
        let mut new_lines: &[String] = &hunk.new_lines;
        let mut found = seek_sequence(&original, pattern, line_index, hunk.is_end_of_file);
        if found.is_none() && pattern.last().is_some_and(String::is_empty) {
            pattern = &pattern[..pattern.len() - 1];
            if new_lines.last().is_some_and(String::is_empty) {
                new_lines = &new_lines[..new_lines.len() - 1];
            }
            found = seek_sequence(&original, pattern, line_index, hunk.is_end_of_file);
        }

        let Some(found) = found else {
            return ApplyHunksResult::Err {
                failure: HunkApplyFailure {
                    hunk_line_number: hunk.line_number,
                    stage: HunkFailureStage::OldLines,
                    search_start: line_index,
                    pattern: hunk.old_lines.clone(),
                },
            };
        };

        replacements.push(Replacement {
            start: found,
            old_length: pattern.len(),
            new_lines: new_lines.to_vec(),
        });
        line_index = found + pattern.len();
    }

    // Rust's `sort_by_key` is stable, preserving patch order for insertions at the same index
    // (`apply.ts:104`).
    replacements.sort_by_key(|r| r.start);
    let mut lines = original;
    for replacement in replacements.into_iter().rev() {
        let start = replacement.start.min(lines.len());
        let end = replacement
            .start
            .saturating_add(replacement.old_length)
            .min(lines.len());
        lines.splice(start..end, replacement.new_lines);
    }

    if lines.last().map(String::as_str) != Some("") {
        lines.push(String::new());
    }
    ApplyHunksResult::Ok {
        after: lines.join("\n"),
    }
}
