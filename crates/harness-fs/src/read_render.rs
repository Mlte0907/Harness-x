//! Pure read windowing and line-numbered envelope formatting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/read.ts:15,21,24-33` (`READ_LIMIT=2000`,
//!     `STREAM_MIN_SIZE=10MiB`, `ReadToolCaps`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/read-render.ts:11-187` (`READ_MAX_LINE_LENGTH=2000`,
//!     `READ_MAX_BYTES=50KiB`, `ReadWindow`, `FileTextLine`, `WindowResult`,
//!     `FileReadOutcome`, `buildWindow`, `formatReadOutput`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt` (character-boundary safe truncation; bounded
//!     per-line buffering so a single newline-free giant line cannot grow memory unboundedly)
//! - **Own design (`own-design`)**:
//!   - Synchronous chunk iterator input (`IntoIterator<Item = Result<String, FsError>>`);
//!     `max_line_length` counts Unicode scalar values (`char`) rather than UTF-16 code units
//!     (safe at UTF-8 boundaries; identical for ASCII and BMP characters).

use crate::types::{FsError, FsErrorCode};

/// Default and maximum number of lines returned by one `read` call
/// (`upstream/dsh/packages/fs/tool-fs/src/read.ts:15`).
pub const READ_LIMIT: usize = 2000;

/// Default streaming threshold in bytes (10 MiB): files at or above this size stream
/// (`upstream/dsh/packages/fs/tool-fs/src/read.ts:21`).
pub const STREAM_MIN_SIZE: u64 = 10 * 1024 * 1024;

/// Default maximum characters returned for a single line before truncation
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:11`).
pub const READ_MAX_LINE_LENGTH: usize = 2000;

/// Default maximum UTF-8 bytes returned for selected lines in one `read` call (50 KiB)
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:14`).
pub const READ_MAX_BYTES: usize = 50 * 1024;

/// Resolved read-tool caps (`upstream/dsh/packages/fs/tool-fs/src/read.ts:24-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadToolCaps {
    /// Default and maximum number of lines returned by one call.
    pub limit: usize,
    /// Maximum characters returned for a single line.
    pub max_line_length: usize,
    /// Maximum UTF-8 bytes returned for selected lines.
    pub max_bytes: usize,
    /// Files at or above this size stream instead of loading whole into memory.
    pub stream_min_size: u64,
}

impl Default for ReadToolCaps {
    fn default() -> Self {
        Self {
            limit: READ_LIMIT,
            max_line_length: READ_MAX_LINE_LENGTH,
            max_bytes: READ_MAX_BYTES,
            stream_min_size: STREAM_MIN_SIZE,
        }
    }
}

impl ReadToolCaps {
    /// Validate that every cap is a positive integer (`tool-fs/src/index.ts:68-73`).
    pub fn validate(&self) -> Result<(), FsError> {
        let checks = [
            ("read_limit", self.limit as u64),
            ("read_max_line_length", self.max_line_length as u64),
            ("read_max_bytes", self.max_bytes as u64),
            ("read_stream_min_size", self.stream_min_size),
        ];
        for (name, val) in checks {
            if val < 1 {
                return Err(FsError::new(
                    FsErrorCode::IoError,
                    format!("tool-fs: {name} must be a positive integer"),
                    format!("{name} >= 1"),
                    "0",
                    "harness-fs::read_render::ReadToolCaps::validate (dsh tool-fs/src/index.ts:68-73)",
                    "configure positive integer read caps",
                ));
            }
        }
        Ok(())
    }
}

/// Resolved read window parameters (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:17-26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadWindow {
    /// 1-based first line to return.
    pub offset: usize,
    /// Maximum number of lines to return.
    pub limit: usize,
    /// Maximum characters per line; longer lines are truncated with a suffix.
    pub max_line_length: usize,
    /// Maximum UTF-8 bytes of selected output; overflow stops collection and sets `truncated_by_bytes`.
    pub max_bytes: usize,
}

/// One numbered line returned from a text file
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:29-34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTextLine {
    /// 1-based line number in the file.
    pub number: usize,
    /// Line text without its trailing newline or `\r`.
    pub text: String,
}

/// Windowed read result produced by [`build_window`]
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:37-44`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowResult {
    /// Returned numbered lines.
    pub lines: Vec<FileTextLine>,
    /// Exact total line count in the file.
    pub total_lines: usize,
    /// Whether selected output hit the `max_bytes` cap.
    pub truncated_by_bytes: bool,
}

/// Bounded read outcome formatted by [`format_read_output`]
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:47-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReadOutcome {
    /// 1-based first line requested.
    pub offset: usize,
    /// Returned numbered lines.
    pub lines: Vec<FileTextLine>,
    /// Exact total line count in the file.
    pub total_lines: usize,
    /// Whether selected output hit the byte cap.
    pub truncated_by_bytes: bool,
}

struct WindowAccumulator {
    lines: Vec<FileTextLine>,
    total_lines: usize,
    output_bytes: usize,
    truncated_by_bytes: bool,
}

impl WindowAccumulator {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            total_lines: 0,
            output_bytes: 0,
            truncated_by_bytes: false,
        }
    }

    fn wants_next_line(&self, req: &ReadWindow) -> bool {
        !self.truncated_by_bytes
            && self.total_lines + 1 >= req.offset
            && self.lines.len() < req.limit
    }

    fn consume_line(&mut self, raw_line: &str, req: &ReadWindow) {
        let wanted = self.wants_next_line(req);
        self.total_lines += 1;
        if !wanted {
            return;
        }
        let text = truncate_line(raw_line, req.max_line_length);
        let bytes = text.len() + if !self.lines.is_empty() { 1 } else { 0 };
        if self.output_bytes + bytes > req.max_bytes {
            self.truncated_by_bytes = true;
            return;
        }
        self.output_bytes += bytes;
        self.lines.push(FileTextLine {
            number: self.total_lines,
            text,
        });
    }
}

fn truncate_line(line: &str, max_line_length: usize) -> String {
    let mut chars = line.char_indices();
    if let Some((byte_idx, _)) = chars.nth(max_line_length) {
        format!(
            "{}... (line truncated to {max_line_length} chars)",
            &line[..byte_idx]
        )
    } else {
        line.to_owned()
    }
}

fn strip_carriage_return(line: &str) -> &str {
    line.strip_suffix('\r').unwrap_or(line)
}

/// Build one bounded line-numbered window from decoded text chunks while still scanning
/// to an exact total line count (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:116-160`).
///
/// Returns `FS_NOT_FOUND` when `request.offset` is past EOF (except `offset == 1` on an
/// empty 0-line file).
pub fn build_window<I>(
    chunks: I,
    request: &ReadWindow,
    display_path: &str,
) -> Result<WindowResult, FsError>
where
    I: IntoIterator<Item = Result<String, FsError>>,
{
    let mut acc = WindowAccumulator::new();
    // Two chars past max_line_length still prove overflow after stripping a trailing `\r`.
    let line_char_cap = request.max_line_length.saturating_add(2);
    let mut line_buffer = String::new();
    let mut line_buffer_chars: usize = 0;
    let mut line_has_text = false;

    let append_segment = |segment: &str,
                          acc: &WindowAccumulator,
                          buf: &mut String,
                          buf_chars: &mut usize| {
        if segment.is_empty() || !acc.wants_next_line(request) || *buf_chars >= line_char_cap {
            return;
        }
        let room = line_char_cap - *buf_chars;
        for ch in segment.chars().take(room) {
            buf.push(ch);
            *buf_chars += 1;
        }
    };

    for chunk_res in chunks {
        let chunk = chunk_res?;
        let mut start = 0usize;
        while let Some(rel_nl) = chunk[start..].find('\n') {
            let nl_pos = start + rel_nl;
            append_segment(&chunk[start..nl_pos], &acc, &mut line_buffer, &mut line_buffer_chars);
            let cleaned = strip_carriage_return(&line_buffer);
            acc.consume_line(cleaned, request);
            line_buffer.clear();
            line_buffer_chars = 0;
            line_has_text = false;
            start = nl_pos + 1;
        }
        if start < chunk.len() {
            append_segment(&chunk[start..], &acc, &mut line_buffer, &mut line_buffer_chars);
            line_has_text = true;
        }
    }

    if line_has_text {
        let cleaned = strip_carriage_return(&line_buffer);
        acc.consume_line(cleaned, request);
    }

    if !acc.truncated_by_bytes
        && request.offset > acc.total_lines
        && !(acc.total_lines == 0 && request.offset == 1)
    {
        return Err(FsError::new(
            FsErrorCode::NotFound,
            format!(
                "offset {} is out of range for \"{display_path}\" ({} lines)",
                request.offset, acc.total_lines
            ),
            format!("offset <= {}", acc.total_lines.max(1)),
            format!("offset {}", request.offset),
            "harness-fs::read_render::build_window (dsh tool-fs/src/read-render.ts:99-101)",
            "pass an offset within the file's line count",
        ));
    }

    Ok(WindowResult {
        lines: acc.lines,
        total_lines: acc.total_lines,
        truncated_by_bytes: acc.truncated_by_bytes,
    })
}

/// Format a read outcome as the model-facing line-numbered envelope
/// (`upstream/dsh/packages/fs/tool-fs/src/read-render.ts:169-187`).
pub fn format_read_output(display_path: &str, outcome: &FileReadOutcome) -> String {
    let end_line = outcome
        .lines
        .last()
        .map(|l| l.number)
        .unwrap_or_else(|| outcome.offset.saturating_sub(1));

    let footer = if outcome.truncated_by_bytes {
        format!(
            "(Output capped. Showing lines {}-{end_line}. Use offset={} to continue.)",
            outcome.offset,
            end_line + 1
        )
    } else if end_line < outcome.total_lines {
        format!(
            "(Showing lines {}-{end_line} of {}. Use offset={} to continue.)",
            outcome.offset,
            outcome.total_lines,
            end_line + 1
        )
    } else {
        format!("(End of file - total {} lines)", outcome.total_lines)
    };

    let body = if outcome.lines.is_empty() {
        footer
    } else {
        let numbered: Vec<String> = outcome
            .lines
            .iter()
            .map(|l| format!("{}: {}", l.number, l.text))
            .collect();
        format!("{}\n\n{footer}", numbered.join("\n"))
    };

    format!("<path>{display_path}</path>\n<type>file</type>\n<content>\n{body}\n</content>")
}
