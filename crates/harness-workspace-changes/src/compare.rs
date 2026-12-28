//! Pure-`std` bounded line comparison (Myers shortest edit script + unified hunks) with
//! budget-controlled degradation to whole-file coarse replacement.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/compare.ts:1-66`
//!     (`CONTEXT_LINES`, `Comparison`, `terminated`, `lines`, `compareText`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/compare.spec.ts:1-42`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero wall-clock
//!     calls; pure deterministic [`CompareBudget`] replaces wall-clock `timeoutMs`)
//!   - `upstream/blood-guide/traps.txt:19-28` (iterative Myers diff without recursion, bounded
//!     trace-cell and line budgets anti-DoS, checked arithmetic, zero panics)

use std::fmt;

use crate::types::{
    WorkspaceDiffHunk, DEFAULT_MAX_DIFF_LINES, DEFAULT_MAX_DIFF_WORK_STEPS,
};

/// Context lines around each change, the unified-diff default (`compare.ts:6`).
pub const CONTEXT_LINES: usize = 3;

/// Pure-logic resource budget replacing wall-clock `timeoutMs` (`compare.ts:36-45`).
///
/// When either side exceeds `max_lines` or Myers diff work exceeds `max_work_steps`, comparison
/// degrades cleanly to one coarse hunk replacing all old lines with all new lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompareBudget {
    /// Maximum lines per side eligible for fine-grained line diffing.
    pub max_lines: usize,
    /// Maximum Myers trace cells / work steps before degrading to coarse replacement.
    pub max_work_steps: usize,
}

impl Default for CompareBudget {
    fn default() -> Self {
        Self {
            max_lines: DEFAULT_MAX_DIFF_LINES,
            max_work_steps: DEFAULT_MAX_DIFF_WORK_STEPS,
        }
    }
}

/// Hunks, whether the budget degraded them to coarse replacement, and changed-line totals
/// (`compare.ts:9-14`).
#[derive(Clone, PartialEq, Eq)]
pub struct Comparison {
    /// Unified-diff hunks in file order; empty when both sides hold identical lines.
    pub hunks: Vec<WorkspaceDiffHunk>,
    /// True when the comparison budget was exceeded and every line is shown as replaced.
    pub coarse: bool,
    /// Total added lines across all hunks.
    pub added: u64,
    /// Total deleted lines across all hunks.
    pub deleted: u64,
}

impl fmt::Debug for Comparison {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Comparison")
            .field("hunk_count", &self.hunks.len())
            .field("coarse", &self.coarse)
            .field("added", &self.added)
            .field("deleted", &self.deleted)
            .finish()
    }
}

/// Split text into content lines, matching `terminated` + `lines` in `compare.ts:20-27`.
///
/// Empty text yields zero lines; a missing trailing newline is ignored so the final line
/// compares by content alone.
fn split_lines(text: &str) -> Vec<&str> {
    if text.is_empty() {
        return Vec::new();
    }
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    trimmed.split('\n').collect()
}

/// Compare two whole-file texts line by line (`compare.ts:36-65`).
///
/// `None` means the file did not exist on that side. Exceeding `budget` yields one coarse hunk
/// deleting every old line and adding every new line.
pub fn compare_text(before: Option<&str>, after: Option<&str>, budget: CompareBudget) -> Comparison {
    let old_lines = split_lines(before.unwrap_or(""));
    let new_lines = split_lines(after.unwrap_or(""));

    if old_lines == new_lines {
        return Comparison {
            hunks: Vec::new(),
            coarse: false,
            added: 0,
            deleted: 0,
        };
    }

    let total_lines = old_lines.len().saturating_add(new_lines.len());
    if old_lines.len() > budget.max_lines
        || new_lines.len() > budget.max_lines
        || budget.max_work_steps == 0
        || total_lines > budget.max_work_steps
    {
        return coarse_comparison(&old_lines, &new_lines);
    }

    // Fast path when one side is empty (within budget): exact single hunk without Myers trace.
    if old_lines.is_empty() || new_lines.is_empty() {
        let mut body = Vec::with_capacity(total_lines);
        for line in &old_lines {
            body.push(format!("-{line}"));
        }
        for line in &new_lines {
            body.push(format!("+{line}"));
        }
        return Comparison {
            hunks: vec![WorkspaceDiffHunk {
                old_start: 1,
                old_lines: old_lines.len(),
                new_start: 1,
                new_lines: new_lines.len(),
                lines: body,
            }],
            coarse: false,
            added: new_lines.len() as u64,
            deleted: old_lines.len() as u64,
        };
    }

    match myers_diff(&old_lines, &new_lines, budget.max_work_steps) {
        Some(ops) => {
            let hunks = build_hunks(&old_lines, &new_lines, &ops);
            let mut added: u64 = 0;
            let mut deleted: u64 = 0;
            for hunk in &hunks {
                for line in &hunk.lines {
                    if line.starts_with('+') {
                        added = added.saturating_add(1);
                    } else if line.starts_with('-') {
                        deleted = deleted.saturating_add(1);
                    }
                }
            }
            Comparison {
                hunks,
                coarse: false,
                added,
                deleted,
            }
        }
        None => coarse_comparison(&old_lines, &new_lines),
    }
}

fn coarse_comparison(old_lines: &[&str], new_lines: &[&str]) -> Comparison {
    let mut body = Vec::with_capacity(old_lines.len().saturating_add(new_lines.len()));
    for line in old_lines {
        body.push(format!("-{line}"));
    }
    for line in new_lines {
        body.push(format!("+{line}"));
    }
    Comparison {
        hunks: vec![WorkspaceDiffHunk {
            old_start: 1,
            old_lines: old_lines.len(),
            new_start: 1,
            new_lines: new_lines.len(),
            lines: body,
        }],
        coarse: true,
        added: new_lines.len() as u64,
        deleted: old_lines.len() as u64,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EditOp {
    Equal { old_idx: usize, new_idx: usize },
    Delete { old_idx: usize },
    Insert { new_idx: usize },
}

/// Iterative Myers shortest-edit-script algorithm bounded by `max_work_steps` trace cells.
/// Returns `None` if the budget is exceeded (triggering coarse fallback).
fn myers_diff(a: &[&str], b: &[&str], max_work_steps: usize) -> Option<Vec<EditOp>> {
    let n = a.len();
    let m = b.len();
    let max_d = n.saturating_add(m);

    let mut trace: Vec<Vec<usize>> = Vec::new();
    let mut work_used: usize = 0;

    // d = 0
    {
        work_used = work_used.checked_add(1)?;
        if work_used > max_work_steps {
            return None;
        }
        let mut x = 0usize;
        while x < n && x < m && a[x] == b[x] {
            x += 1;
        }
        trace.push(vec![x]);
        if x == n && x == m {
            return Some(backtrack_myers(&trace, n, m));
        }
    }

    for d in 1..=max_d {
        let width = d.checked_mul(2)?.checked_add(1)?;
        work_used = work_used.checked_add(width)?;
        if work_used > max_work_steps {
            return None;
        }

        let prev = trace.last()?;
        let prev_offset = (d - 1) as isize;
        let cur_offset = d as isize;
        let mut cur = vec![0usize; width];
        let mut found = false;

        let mut k = -(d as isize);
        while k <= d as isize {
            let down = k == -(d as isize)
                || (k != d as isize
                    && prev[(k - 1 + prev_offset) as usize]
                        < prev[(k + 1 + prev_offset) as usize]);

            let mut x = if down {
                prev[(k + 1 + prev_offset) as usize]
            } else {
                prev[(k - 1 + prev_offset) as usize].saturating_add(1)
            };
            let y_isize = (x as isize).checked_sub(k)?;
            let mut y = usize::try_from(y_isize).ok()?;

            while x < n && y < m && a[x] == b[y] {
                x += 1;
                y += 1;
            }

            cur[(k + cur_offset) as usize] = x;
            if x == n && y == m {
                found = true;
                break;
            }
            k += 2;
        }

        trace.push(cur);
        if found {
            return Some(backtrack_myers(&trace, n, m));
        }
    }

    None
}

fn backtrack_myers(trace: &[Vec<usize>], n: usize, m: usize) -> Vec<EditOp> {
    let mut ops = Vec::new();
    let mut x = n;
    let mut y = m;

    for d in (1..trace.len()).rev() {
        let prev = &trace[d - 1];
        let prev_offset = (d - 1) as isize;
        let k = x as isize - y as isize;

        let down = k == -(d as isize)
            || (k != d as isize
                && prev[(k - 1 + prev_offset) as usize] < prev[(k + 1 + prev_offset) as usize]);

        let prev_k = if down { k + 1 } else { k - 1 };
        let prev_x = prev[(prev_k + prev_offset) as usize];
        let prev_y = (prev_x as isize - prev_k) as usize;

        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
            ops.push(EditOp::Equal {
                old_idx: x,
                new_idx: y,
            });
        }

        if down {
            if y > 0 {
                y -= 1;
                ops.push(EditOp::Insert { new_idx: y });
            }
        } else if x > 0 {
            x -= 1;
            ops.push(EditOp::Delete { old_idx: x });
        }
    }

    while x > 0 && y > 0 {
        x -= 1;
        y -= 1;
        ops.push(EditOp::Equal {
            old_idx: x,
            new_idx: y,
        });
    }

    ops.reverse();
    ops
}

fn build_hunks(old_lines: &[&str], new_lines: &[&str], ops: &[EditOp]) -> Vec<WorkspaceDiffHunk> {
    if ops.is_empty() {
        return Vec::new();
    }

    // Record (old_pos_before, new_pos_before) for every op so hunk starts are O(1).
    let mut coords = Vec::with_capacity(ops.len());
    let mut old_pos = 0usize;
    let mut new_pos = 0usize;
    for &op in ops {
        coords.push((old_pos, new_pos));
        match op {
            EditOp::Equal { .. } => {
                old_pos += 1;
                new_pos += 1;
            }
            EditOp::Delete { .. } => {
                old_pos += 1;
            }
            EditOp::Insert { .. } => {
                new_pos += 1;
            }
        }
    }

    // Build merged inclusive op ranges around every non-Equal edit with CONTEXT_LINES padding.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if matches!(op, EditOp::Equal { .. }) {
            continue;
        }
        let start = idx.saturating_sub(CONTEXT_LINES);
        let end = idx.saturating_add(CONTEXT_LINES).min(ops.len() - 1);
        if let Some(last) = ranges.last_mut() {
            if start <= last.1.saturating_add(1) {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut hunks = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let (hunk_old_pos, hunk_new_pos) = coords[start];
        let mut hunk_old_lines = 0usize;
        let mut hunk_new_lines = 0usize;
        let mut body = Vec::with_capacity(end.saturating_sub(start).saturating_add(1));

        for &op in &ops[start..=end] {
            match op {
                EditOp::Equal { old_idx, .. } => {
                    hunk_old_lines += 1;
                    hunk_new_lines += 1;
                    body.push(format!(" {}", old_lines[old_idx]));
                }
                EditOp::Delete { old_idx } => {
                    hunk_old_lines += 1;
                    body.push(format!("-{}", old_lines[old_idx]));
                }
                EditOp::Insert { new_idx } => {
                    hunk_new_lines += 1;
                    body.push(format!("+{}", new_lines[new_idx]));
                }
            }
        }

        hunks.push(WorkspaceDiffHunk {
            old_start: hunk_old_pos.saturating_add(1),
            old_lines: hunk_old_lines,
            new_start: hunk_new_pos.saturating_add(1),
            new_lines: hunk_new_lines,
            lines: body,
        });
    }

    hunks
}
