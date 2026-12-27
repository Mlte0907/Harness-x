//! Contextual hunk diff computation and guarded-mutation error remediation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/diff.ts:10-59` (`DIFF_CONTEXT=3`, `FileDiff`,
//!     `computeHunkDiffs`)
//!   - `upstream/dsh/packages/fs/tool-fs/src/error.ts:28-41` (`remediateFsError`)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` line-level LCS diff with prefix/suffix trimming and bounded DP cell budget
//!     (replaces npm `diff`'s `structuredPatch` with zero third-party dependencies; falls back
//!     to a single whole-region hunk when the trimmed changed slice exceeds `MAX_LCS_CELLS`).

use crate::types::{FsError, FsErrorCode};

/// Context lines shown on each side of an applied hunk
/// (`upstream/dsh/packages/fs/tool-fs/src/diff.ts:10`).
pub const DIFF_CONTEXT: usize = 3;

/// Upper bound on DP table cells (`old_mid * new_mid`) for exact LCS line diffing before
/// falling back to a single bounded hunk over the trimmed changed span.
const MAX_LCS_CELLS: usize = 2_000_000;

/// One contextual diff hunk stamped with the file path
/// (`upstream/dsh/packages/fs/tool-fs/src/diff.ts:34-58`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDiff {
    /// Model/canonical path stamped on this diff hunk.
    pub path: String,
    /// Previous hunk text (including context lines), or `None` for a pure insertion.
    pub old_text: Option<String>,
    /// New hunk text (including context lines).
    pub new_text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

/// Split LF-normalized text into lines for diffing; an empty string has zero lines.
fn split_diff_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    trimmed.split('\n').collect()
}

/// Compute one [`FileDiff`] per applied hunk between LF-normalized `before` and `after`,
/// each carrying up to [`DIFF_CONTEXT`] (3) context lines on both sides
/// (`upstream/dsh/packages/fs/tool-fs/src/diff.ts:34-59`).
///
/// Returns an empty `Vec` when `before == after`. Pure insertions set `old_text: None`.
pub fn compute_hunk_diffs(path: &str, before: &str, after: &str) -> Vec<FileDiff> {
    if before == after {
        return Vec::new();
    }

    let old_lines = split_diff_lines(before);
    let new_lines = split_diff_lines(after);

    let ops = diff_lines(&old_lines, &new_lines);
    group_into_hunks(path, &ops, DIFF_CONTEXT)
}

fn diff_lines<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Trim common prefix.
    let mut prefix = 0usize;
    let min_len = old.len().min(new.len());
    while prefix < min_len && old[prefix] == new[prefix] {
        prefix += 1;
    }

    // Trim common suffix after prefix.
    let mut suffix = 0usize;
    while suffix < (old.len() - prefix).min(new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for &line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    if old_mid.is_empty() {
        for &line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    } else if new_mid.is_empty() {
        for &line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
    } else if old_mid.len().saturating_mul(new_mid.len()) <= MAX_LCS_CELLS {
        // Exact LCS DP on the trimmed middle slice.
        let m = old_mid.len();
        let n = new_mid.len();
        let cols = n + 1;
        let mut dp = vec![0u32; (m + 1) * cols];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * cols + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    } else {
        // Bounded fallback for very large changed regions: emit one hunk covering the trimmed span.
        for &line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for &line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    }

    for &line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn group_into_hunks(path: &str, ops: &[DiffOp<'_>], context: usize) -> Vec<FileDiff> {
    // Identify contiguous ranges of non-Equal ops.
    let mut change_spans: Vec<(usize, usize)> = Vec::new();
    let mut idx = 0;
    while idx < ops.len() {
        if !matches!(ops[idx], DiffOp::Equal(_)) {
            let start = idx;
            while idx < ops.len() && !matches!(ops[idx], DiffOp::Equal(_)) {
                idx += 1;
            }
            change_spans.push((start, idx));
        } else {
            idx += 1;
        }
    }
    if change_spans.is_empty() {
        return Vec::new();
    }

    // Merge spans whose expanded context windows overlap or touch.
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in change_spans {
        let win_start = start.saturating_sub(context);
        let win_end = (end + context).min(ops.len());
        if let Some(last) = merged.last_mut() {
            if win_start <= last.1 {
                last.1 = last.1.max(win_end);
                continue;
            }
        }
        merged.push((win_start, win_end));
    }

    let mut diffs = Vec::with_capacity(merged.len());
    for (hunk_start, hunk_end) in merged {
        let mut old_lines = Vec::new();
        let mut new_lines = Vec::new();
        for op in &ops[hunk_start..hunk_end] {
            match *op {
                DiffOp::Equal(line) => {
                    old_lines.push(line);
                    new_lines.push(line);
                }
                DiffOp::Delete(line) => {
                    old_lines.push(line);
                }
                DiffOp::Insert(line) => {
                    new_lines.push(line);
                }
            }
        }
        diffs.push(FileDiff {
            path: path.to_owned(),
            old_text: if old_lines.is_empty() {
                None
            } else {
                Some(old_lines.join("\n"))
            },
            new_text: new_lines.join("\n"),
        });
    }
    diffs
}

/// Render the stable model-facing diagnostic for guarded-mutation failures
/// (`upstream/dsh/packages/fs/tool-fs/src/error.ts:28-41`):
/// - `FS_NOT_OBSERVED` -> path-aware read remedy (`cannot modify "<display>": file has not been read — read the file, then retry`)
/// - `FS_STALE_VERSION` -> appends ` — re-read the file, then retry`
/// - All other codes pass through unchanged.
pub fn remediate_fs_error(error: FsError, display_path: &str) -> FsError {
    match error.code {
        FsErrorCode::NotObserved => {
            let cause = error.message;
            FsError::new(
                FsErrorCode::NotObserved,
                format!(
                    "cannot modify \"{display_path}\": file has not been read — read the file, then retry"
                ),
                error.expected,
                error.found,
                "harness-fs::diff::remediate_fs_error (dsh tool-fs/src/error.ts:30-36)",
                "read the file first, then retry the modification",
            )
            .with_cause(cause)
        }
        FsErrorCode::StaleVersion => {
            let cause = error.message.clone();
            FsError::new(
                FsErrorCode::StaleVersion,
                format!("{} — re-read the file, then retry", error.message),
                error.expected,
                error.found,
                "harness-fs::diff::remediate_fs_error (dsh tool-fs/src/error.ts:37-39)",
                "re-read the file to refresh its observed version, then retry",
            )
            .with_cause(cause)
        }
        _ => error,
    }
}
