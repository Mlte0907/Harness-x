//! Internal patch execution outcomes, failure diagnostics, and operation-local plans.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:1-88` (`PatchExecutionRequest`,
//!     `PatchOperationRecord`, `PatchFileChange`, `PatchFailureCode`, `PatchFailure`,
//!     `PatchRefusal`, `PatchOperationOutcome`, `PatchExecutionReport`,
//!     `PlannedOperation`, `PatchPlan`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums [`PatchOperationKind`],
//!     [`PatchFailureCode`], [`PatchOperationOutcome`], [`PatchExecutionReport`],
//!     [`PlannedOperationKind`])
//! - **Own design (`own-design`)**:
//!   - `sandboxPolicy` (`SandboxExecutionPolicy`) is omitted until the dedicated P0
//!     `fs-sandbox` batch; `abort: Option<Arc<AtomicBool>>` replaces `AbortSignal`.

use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use harness_types::ErrorCode;

use crate::fs_patch::PatchHunk;
use crate::types::{FsErrorCode, FsTarget};

/// One patch execution request (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:7-12`).
#[derive(Debug, Clone)]
pub struct PatchExecutionRequest {
    /// Raw patch text from the model.
    pub patch: String,
    /// Optional synchronous cancellation flag (replaces `exec.signal`).
    pub abort: Option<Arc<AtomicBool>>,
}

impl PatchExecutionRequest {
    /// Construct a request for `patch` with no cancellation flag.
    pub fn new(patch: impl Into<String>) -> Self {
        Self {
            patch: patch.into(),
            abort: None,
        }
    }

    /// Attach a synchronous cancellation flag.
    pub fn with_abort(mut self, abort: Arc<AtomicBool>) -> Self {
        self.abort = Some(abort);
        self
    }
}

/// File effect kind represented by one patch operation
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatchOperationKind {
    Add,
    Update,
    Delete,
    Move,
}

impl PatchOperationKind {
    /// Exact lowercase string matching DSH `'add' | 'update' | 'delete' | 'move'`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Move => "move",
        }
    }
}

impl fmt::Display for PatchOperationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One file operation record; unresolved paths retain their original patch spelling
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:15-26`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchOperationRecord {
    /// Zero-based position in the patch.
    pub index: usize,
    /// File effect represented by this operation.
    pub kind: PatchOperationKind,
    /// Source display path (created path for add), or raw patch path if resolution failed.
    pub path: String,
    /// Move destination display path, or raw patch path if resolution failed.
    pub destination: Option<String>,
    /// One-based patch line of the operation header.
    pub patch_line: usize,
}

/// LF text before and after one effect; `None` means absence or an unavailable provider basis
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:29-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchFileChange {
    /// Canonical absolute process path that changed.
    pub path: String,
    /// Previous text, or `None` for absence or an unavailable basis.
    pub before: Option<String>,
    /// Published text, or `None` after deletion.
    pub after: Option<String>,
}

/// Filesystem failures plus syntax and disallowed symlink-source diagnostics
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:39`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PatchFailureCode {
    Fs(FsErrorCode),
    PatchSyntax,
    PatchSymlinkSource,
}

impl PatchFailureCode {
    /// Exact wire code string matching DSH `PatchFailureCode`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs(code) => code.as_str(),
            Self::PatchSyntax => "PATCH_SYNTAX",
            Self::PatchSymlinkSource => "PATCH_SYMLINK_SOURCE",
        }
    }

    /// Returns `true` for patch-specific error codes (`PatchToolError` in DSH),
    /// `false` for `FsErrorCode` (`FsError` in DSH).
    pub const fn is_patch_tool_code(self) -> bool {
        matches!(self, Self::PatchSyntax | Self::PatchSymlinkSource)
    }

    /// Map onto the workspace [`ErrorCode`] registry.
    pub const fn to_harness_error_code(self) -> ErrorCode {
        match self {
            Self::Fs(code) => code.to_harness_error_code(),
            Self::PatchSyntax | Self::PatchSymlinkSource => ErrorCode::InvalidInput,
        }
    }
}

impl fmt::Display for PatchFailureCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Actionable diagnostic ready for model output
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:42-49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchFailure {
    /// Stable machine-readable reason.
    pub code: PatchFailureCode,
    /// Message after filesystem remediation.
    pub message: String,
    /// Patch line of an unmatched hunk, when applicable.
    pub hunk_line: Option<usize>,
}

/// One operation refused before any write
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:52-55`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchRefusal {
    pub operation: PatchOperationRecord,
    pub failure: PatchFailure,
}

/// Outcome of one operation in the commit phase; retains completed effects even when
/// a move fails halfway (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:58-62`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchOperationOutcome {
    Completed {
        operation: PatchOperationRecord,
        changes: Vec<PatchFileChange>,
    },
    Failed {
        operation: PatchOperationRecord,
        failure: PatchFailure,
        changes: Vec<PatchFileChange>,
    },
    Unknown {
        operation: PatchOperationRecord,
        failure: PatchFailure,
    },
    Skipped {
        operation: PatchOperationRecord,
    },
}

/// Syntax and preflight refusals prevent all writes; a commit failure stops later operations
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:65-68`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchExecutionReport {
    Syntax {
        failure: PatchFailure,
    },
    Preflight {
        refusals: Vec<PatchRefusal>,
    },
    Commit {
        outcomes: Vec<PatchOperationOutcome>,
        affected_paths: Vec<String>,
        cancelled: bool,
    },
}

/// Kind-specific payload of a [`PlannedOperation`]
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:75-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlannedOperationKind {
    Add {
        content: String,
    },
    Update {
        hunks: Vec<PatchHunk>,
    },
    Delete,
    Move {
        destination: FsTarget,
        hunks: Vec<PatchHunk>,
    },
}

/// Resolved operation with raw source spelling retained for no-follow `lstat` inspection
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:71-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedOperation {
    pub record: PatchOperationRecord,
    pub target: FsTarget,
    pub raw_path: String,
    pub kind: PlannedOperationKind,
}

/// Resolved operations and path-resolution refusals in one parsed patch
/// (`upstream/dsh/packages/fs/tool-fs/src/patch/types.ts:83-88`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchPlan {
    /// Resolved operations in patch order.
    pub operations: Vec<PlannedOperation>,
    /// Resolution refusals; unresolvable paths retain their raw patch spelling.
    pub refusals: Vec<PatchRefusal>,
}
