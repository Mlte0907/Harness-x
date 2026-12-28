//! Bounded parsing of `git diff-tree -r -M -z --numstat` output.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/numstat.ts:1-52`
//!     (`NumstatEntry`, `parseNumstat`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/numstat.spec.ts:1-35`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (strict ASCII decimal `u64` parsing with overflow
//!     rejection, byte & entry DoS caps, fail-closed path escape rejection on `..` / absolute
//!     paths, zero panics)
//!   - `AGENTS.md` §6 (redacted `Debug` never leaks paths; error messages never echo raw records)

use std::fmt;

use crate::error::{WorkspaceChangesError, WorkspaceChangesErrorCode};
use crate::paths::normalize_confined_relative_path;
use crate::types::{DEFAULT_OUTPUT_MAX_BYTES, MAX_NUMSTAT_ENTRIES};

/// One `--numstat` record; paths are slash-separated and relative to the repository root
/// (`numstat.ts:4-10`).
#[derive(Clone, PartialEq, Eq)]
pub struct NumstatEntry {
    /// Slash-separated repository-relative path.
    pub path: String,
    /// Path before a detected rename, when renamed.
    pub old_path: Option<String>,
    /// Added line count (`0` for binary files).
    pub added: u64,
    /// Deleted line count (`0` for binary files).
    pub deleted: u64,
    /// True when git reported `-\t-` (binary).
    pub binary: bool,
}

impl fmt::Debug for NumstatEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NumstatEntry")
            .field("path_bytes", &self.path.len())
            .field("old_path_bytes", &self.old_path.as_ref().map(String::len))
            .field("added", &self.added)
            .field("deleted", &self.deleted)
            .field("binary", &self.binary)
            .finish()
    }
}

/// Parse NUL-terminated `git diff-tree -r -M -z --numstat` output with default limits
/// (`numstat.ts:20-51`).
pub fn parse_numstat(output: &str) -> Result<Vec<NumstatEntry>, WorkspaceChangesError> {
    parse_numstat_with_limits(output, DEFAULT_OUTPUT_MAX_BYTES, MAX_NUMSTAT_ENTRIES)
}

/// Parse NUL-terminated `git diff-tree -r -M -z --numstat` output with explicit byte and record
/// caps (`numstat.ts:20-51`, Bar v2).
pub fn parse_numstat_with_limits(
    output: &str,
    max_bytes: usize,
    max_entries: usize,
) -> Result<Vec<NumstatEntry>, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::numstat::parse_numstat_with_limits (numstat.ts:20-51)";

    if output.len() > max_bytes {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "numstat output exceeds configured byte cap",
            format!("at most {max_bytes} bytes"),
            format!("{} bytes", output.len()),
            LOC,
            "increase output_max_bytes or treat the turn diff as oversized",
        ));
    }

    if output.is_empty() {
        return Ok(Vec::new());
    }

    if !output.ends_with('\0') {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedNumstat,
            "numstat output is not NUL-terminated",
            "output ending with NUL byte",
            "non-NUL-terminated output",
            LOC,
            "ensure complete stdout from git diff-tree -z --numstat",
        ));
    }

    // Strip the single trailing NUL so `split('\0')` yields exact records.
    let body = &output[..output.len() - 1];
    let mut iter = body.split('\0');
    let mut entries = Vec::new();

    while let Some(record) = iter.next() {
        if entries.len() >= max_entries {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "numstat entry count exceeds configured limit",
                format!("at most {max_entries} entries"),
                format!("more than {max_entries} entries"),
                LOC,
                "raise max_entries or cap diff output",
            ));
        }

        // Only the first two tabs separate fields; a filename keeps its own tabs (`numstat.ts:27-29`).
        let Some(first) = record.find('\t') else {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::MalformedNumstat,
                "malformed numstat record",
                "record with two tab separators",
                "record missing first tab",
                LOC,
                "pass unmodified output from git diff-tree -r -M -z --numstat",
            ));
        };
        let rest = &record[first + 1..];
        let Some(second_rel) = rest.find('\t') else {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::MalformedNumstat,
                "malformed numstat record",
                "record with two tab separators",
                "record missing second tab",
                LOC,
                "pass unmodified output from git diff-tree -r -M -z --numstat",
            ));
        };

        let added_raw = &record[..first];
        let deleted_raw = &rest[..second_rel];
        let path_raw = &rest[second_rel + 1..];

        let (target_raw, old_raw) = if path_raw.is_empty() {
            let Some(old) = iter.next() else {
                return Err(WorkspaceChangesError::new(
                    WorkspaceChangesErrorCode::MalformedNumstat,
                    "malformed numstat rename record",
                    "old path and new path following empty rename slot",
                    "truncated rename record (missing old path)",
                    LOC,
                    "ensure complete NUL-terminated rename pair",
                ));
            };
            let Some(new) = iter.next() else {
                return Err(WorkspaceChangesError::new(
                    WorkspaceChangesErrorCode::MalformedNumstat,
                    "malformed numstat rename record",
                    "old path and new path following empty rename slot",
                    "truncated rename record (missing new path)",
                    LOC,
                    "ensure complete NUL-terminated rename pair",
                ));
            };
            (new, Some(old))
        } else {
            (path_raw, None)
        };

        let (binary, added, deleted) = parse_counts(added_raw, deleted_raw, LOC)?;
        let path = normalize_confined_relative_path(target_raw)?;
        let old_path = match old_raw {
            Some(old) => Some(normalize_confined_relative_path(old)?),
            None => None,
        };

        entries.push(NumstatEntry {
            path,
            old_path,
            added,
            deleted,
            binary,
        });
    }

    Ok(entries)
}

fn parse_counts(
    added_raw: &str,
    deleted_raw: &str,
    location: &'static str,
) -> Result<(bool, u64, u64), WorkspaceChangesError> {
    if added_raw == "-" && deleted_raw == "-" {
        return Ok((true, 0, 0));
    }
    if added_raw == "-" || deleted_raw == "-" {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedNumstat,
            "malformed numstat record: mismatched binary marker",
            "both counts '-' or both unsigned integers",
            "only one side marked '-'",
            location,
            "ensure valid git --numstat counts",
        ));
    }
    let added = parse_ascii_u64(added_raw, "added", location)?;
    let deleted = parse_ascii_u64(deleted_raw, "deleted", location)?;
    Ok((false, added, deleted))
}

fn parse_ascii_u64(
    raw: &str,
    field: &'static str,
    location: &'static str,
) -> Result<u64, WorkspaceChangesError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedNumstat,
            format!("malformed numstat {field} count"),
            "non-negative ASCII decimal integer",
            format!("non-digit {field} field"),
            location,
            "ensure git --numstat emits unsigned line counts",
        ));
    }
    raw.parse::<u64>().map_err(|_| {
        WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::MalformedNumstat,
            format!("numstat {field} count overflowed u64"),
            "u64-representable line count",
            format!("{field} integer overflow"),
            location,
            "reject overflowing numstat counts",
        )
    })
}
