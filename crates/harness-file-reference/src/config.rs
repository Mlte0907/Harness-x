//! File-search defaults and fail-closed configuration validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/file-reference-local/src/search.ts:17-61,117-127`
//!     (`DEFAULT_FILE_SEARCH_MAX_RESULTS`, `DEFAULT_FILE_SEARCH_MAX_ENTRIES`,
//!     `DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES`, `FileSearchConfig`, constructor validation)
//!   - `upstream/dsh/packages/context/file-reference-local/src/index.ts:48-52,213-225`
//!     (`validateConfig`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (positive safe integer bounds, DoS caps on
//!     exclusion list count & entry byte length)
//!   - `AGENTS.md` §6 (structured fail-closed errors; manual `Debug` redacts excluded directory
//!     names)

use std::fmt;

use crate::error::{FileReferenceError, FileReferenceErrorCode};

/// Default maximum file and directory candidates rendered for one query (`search.ts:17`).
pub const DEFAULT_FILE_SEARCH_MAX_RESULTS: usize = 20;
/// Default maximum entries retained in one workspace search index (`search.ts:19`).
pub const DEFAULT_FILE_SEARCH_MAX_ENTRIES: usize = 50_000;
/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforcing upstream `Number.isSafeInteger`
/// (`search.ts:117,120`).
pub const JS_MAX_SAFE_INTEGER: u64 = (1u64 << 53) - 1;
/// Maximum excluded directory entries allowed in [`FileSearchConfig`] (DoS cap).
pub const MAX_EXCLUDED_DIRECTORIES: usize = 1_024;
/// Maximum byte length of a single excluded directory basename (DoS cap).
pub const MAX_EXCLUDED_NAME_BYTES: usize = 1_024;

/// Directory basenames omitted from traversal unless overridden, in exact upstream order
/// (`search.ts:32-48`). `lib` is deliberately absent.
pub const DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES: [&str; 15] = [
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
];

/// Resolved limits and exclusions for one workspace index (`search.ts:51-58`).
///
/// Manual `Debug` redacts `excluded_directories` entries (prints count only).
#[derive(Clone, PartialEq, Eq)]
pub struct FileSearchConfig {
    /// Maximum ranked candidates returned for one query (`search.ts:53`).
    pub max_results: usize,
    /// Maximum indexed files and directories (`search.ts:55`).
    pub max_entries: usize,
    /// Directory basenames never traversed or offered (`search.ts:57`).
    pub excluded_directories: Vec<String>,
}

impl Default for FileSearchConfig {
    fn default() -> Self {
        Self {
            max_results: DEFAULT_FILE_SEARCH_MAX_RESULTS,
            max_entries: DEFAULT_FILE_SEARCH_MAX_ENTRIES,
            excluded_directories: DEFAULT_FILE_SEARCH_EXCLUDED_DIRECTORIES
                .iter()
                .map(|&name| name.to_owned())
                .collect(),
        }
    }
}

impl fmt::Debug for FileSearchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSearchConfig")
            .field("max_results", &self.max_results)
            .field("max_entries", &self.max_entries)
            .field("excluded_directories_count", &self.excluded_directories.len())
            .finish()
    }
}

impl FileSearchConfig {
    /// Validate limits and excluded directory basenames fail-closed
    /// (`search.ts:117-127`, `index.ts:213-225`).
    pub fn validate(&self) -> Result<(), FileReferenceError> {
        let location = "harness-file-reference::config::FileSearchConfig::validate (upstream: search.ts:117-127)";
        let max_results_u64 = u64::try_from(self.max_results).unwrap_or(u64::MAX);
        if self.max_results == 0 || max_results_u64 > JS_MAX_SAFE_INTEGER {
            return Err(FileReferenceError::new(
                FileReferenceErrorCode::FileReferenceInvalidConfig,
                "file search max_results must be a positive safe integer",
                format!("1..={JS_MAX_SAFE_INTEGER}"),
                format!("{}", self.max_results),
                location,
                "set max_results to a positive integer <= Number.MAX_SAFE_INTEGER",
            ));
        }
        let max_entries_u64 = u64::try_from(self.max_entries).unwrap_or(u64::MAX);
        if self.max_entries == 0 || max_entries_u64 > JS_MAX_SAFE_INTEGER {
            return Err(FileReferenceError::new(
                FileReferenceErrorCode::FileReferenceInvalidConfig,
                "file search max_entries must be a positive safe integer",
                format!("1..={JS_MAX_SAFE_INTEGER}"),
                format!("{}", self.max_entries),
                location,
                "set max_entries to a positive integer <= Number.MAX_SAFE_INTEGER",
            ));
        }
        if self.excluded_directories.len() > MAX_EXCLUDED_DIRECTORIES {
            return Err(FileReferenceError::new(
                FileReferenceErrorCode::FileReferenceInvalidConfig,
                "file search excluded_directories exceeds maximum allowed count",
                format!("0..={MAX_EXCLUDED_DIRECTORIES} entries"),
                format!("{} entries", self.excluded_directories.len()),
                location,
                "reduce excluded_directories to at most MAX_EXCLUDED_DIRECTORIES basenames",
            ));
        }
        for (idx, name) in self.excluded_directories.iter().enumerate() {
            if name.is_empty()
                || name.len() > MAX_EXCLUDED_NAME_BYTES
                || name.contains('/')
                || name.contains('\\')
                || name.contains('\0')
            {
                let reason = if name.is_empty() {
                    "empty string"
                } else if name.len() > MAX_EXCLUDED_NAME_BYTES {
                    "exceeds MAX_EXCLUDED_NAME_BYTES"
                } else if name.contains('\0') {
                    "contains NUL byte"
                } else {
                    "contains path separator"
                };
                return Err(FileReferenceError::new(
                    FileReferenceErrorCode::FileReferenceInvalidConfig,
                    "file search excluded_directories entries must be non-empty directory basenames",
                    format!(
                        "non-empty basename (<= {MAX_EXCLUDED_NAME_BYTES} bytes) without '/', '\\\\', or NUL"
                    ),
                    format!("entry[{idx}] ({} bytes: {reason})", name.len()),
                    location,
                    "use single directory basenames such as \".git\" or \"node_modules\"",
                ));
            }
        }
        Ok(())
    }
}
