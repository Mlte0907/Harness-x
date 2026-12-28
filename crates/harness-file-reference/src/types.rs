//! Public file-reference seam types and prompt constant.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference/src/types.ts:1-23`
//!     (`ActiveAtToken`, `FileReferenceCandidate`, `'file' | 'directory'`)
//!   - `upstream/dsh/packages/context/file-reference/src/index.ts:15-16`
//!     (`FILE_REFERENCE_PROMPT`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed `FileReferenceKind` enum)
//!   - `AGENTS.md` §6 (manual `Debug` redacts path/prefix/query text to byte lengths only)

use std::fmt;

/// Model guidance for path-only references selected by a user interface
/// (`upstream/dsh/packages/context/file-reference/src/index.ts:15-16`).
pub const FILE_REFERENCE_PROMPT: &str = "Tokens prefixed with @ are paths the user explicitly referenced. Relative paths resolve from the workspace root; absolute paths identify files or directories on the host. A trailing slash marks a directory: list it when its contents matter. Anything else is a file: use the read tool when its contents are needed, and do not claim to have inspected it before reading. @\"...\" quotes a path containing spaces.";

/// Active `@` token ending at the editor cursor
/// (`upstream/dsh/packages/context/file-reference/src/types.ts:8-15`).
///
/// Manual `Debug` redacts `prefix` and `query` (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveAtToken {
    /// Complete token replaced when the user accepts a completion (`types.ts:10`).
    pub prefix: String,
    /// Path query after `@` or `@"` (`types.ts:12`).
    pub query: String,
    /// Whether the user opened a quoted path (`types.ts:14`).
    pub quoted: bool,
}

impl fmt::Debug for ActiveAtToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveAtToken")
            .field("prefix_bytes", &self.prefix.len())
            .field("query_bytes", &self.query.len())
            .field("quoted", &self.quoted)
            .finish()
    }
}

/// Candidate entry kind (`upstream/dsh/packages/context/file-reference/src/types.ts:22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileReferenceKind {
    /// Regular file; accepting completes the mention (`types.ts:22`).
    File,
    /// Directory; accepting keeps completion open (`types.ts:22`).
    Directory,
}

impl FileReferenceKind {
    /// Wire string representation (`"file"` | `"directory"`, `types.ts:22`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
        }
    }

    /// Parse wire kind string (`types.ts:22`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "file" => Some(Self::File),
            "directory" => Some(Self::Directory),
            _ => None,
        }
    }
}

impl fmt::Display for FileReferenceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One path-only completion candidate inside the target session cwd
/// (`upstream/dsh/packages/context/file-reference/src/types.ts:18-23`).
///
/// Manual `Debug` redacts `path` (prints byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct FileReferenceCandidate {
    /// User-facing path accepted by normal prompts and filesystem tools (`types.ts:20`).
    pub path: String,
    /// Directories keep completion open; files finish the mention (`types.ts:22`).
    pub kind: FileReferenceKind,
}

impl FileReferenceCandidate {
    /// Construct a candidate with explicit path and kind.
    pub fn new(path: impl Into<String>, kind: FileReferenceKind) -> Self {
        Self {
            path: path.into(),
            kind,
        }
    }

    /// Construct a file candidate.
    pub fn file(path: impl Into<String>) -> Self {
        Self::new(path, FileReferenceKind::File)
    }

    /// Construct a directory candidate.
    pub fn directory(path: impl Into<String>) -> Self {
        Self::new(path, FileReferenceKind::Directory)
    }
}

impl fmt::Debug for FileReferenceCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileReferenceCandidate")
            .field("path_bytes", &self.path.len())
            .field("kind", &self.kind)
            .finish()
    }
}
