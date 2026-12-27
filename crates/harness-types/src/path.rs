//! Validated workspace-relative path type (`SafePath`).
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/util/workspace-path/src/index.ts` (`isAbsoluteWorkspacePath`,
//!   `relativeDirectoryUnder` rejecting absolute paths, Windows drive/UNC prefixes, empty and
//!   `..` segments; `fileMediaUrl` rejecting NUL/control characters).
//! - Blood: `upstream/blood-guide/style.txt` (construct-time validation; invalid states unrepresentable).
//! - Own design (`own-design`): `SafePath` newtype normalizing harmless `.` and repeated separators
//!   into canonical `/`-separated workspace-relative form while rejecting absolute paths, Windows
//!   drive/UNC paths, `..` traversal, NUL bytes, and empty/root-only paths.

use std::fmt;
use std::path::Path;
use std::str::FromStr;

use crate::error::{ErrorCode, HarnessError};

/// A validated workspace-relative path guaranteed free of absolute roots, Windows drive/UNC
/// prefixes, NUL bytes, and `..` traversal segments.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafePath(String);

impl SafePath {
    /// Validate and normalize a workspace-relative path.
    ///
    /// Rejects:
    /// - Empty strings or paths resolving to no segments (e.g. `"."`, `"./."`)
    /// - NUL bytes (`'\0'`)
    /// - POSIX absolute paths (`/...`)
    /// - Windows absolute or UNC paths (`\...`, `\\...`, `C:...`, `C:/...`, `C:\...`)
    /// - Parent-directory traversal segments (`..`) across both `/` and `\` separators
    pub fn new(raw: impl AsRef<str>) -> Result<Self, HarnessError> {
        let input = raw.as_ref();
        if input.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "non-empty relative path",
                "empty string \"\"",
                "harness-types::path::SafePath::new",
                "provide a non-empty relative path under the workspace root",
            ));
        }

        if input.bytes().any(|b| b == 0) {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "relative path without NUL bytes",
                format!("{input:?}"),
                "harness-types::path::SafePath::new",
                "remove NUL bytes from the path",
            ));
        }

        if is_absolute_path(input) {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "relative path (no leading '/', '\\\\', or Windows drive prefix)",
                format!("{input:?}"),
                "harness-types::path::SafePath::new",
                "strip the root prefix and pass a workspace-relative path",
            ));
        }

        let mut normalized = Vec::new();
        for segment in input.split(|c| c == '/' || c == '\\') {
            match segment {
                "" | "." => continue,
                ".." => {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidPath,
                        "relative path without '..' parent traversal",
                        format!("{input:?}"),
                        "harness-types::path::SafePath::new",
                        "remove '..' segments so the path stays confined to the workspace root",
                    ));
                }
                other => normalized.push(other),
            }
        }

        if normalized.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "relative path with at least one concrete segment",
                format!("{input:?}"),
                "harness-types::path::SafePath::new",
                "specify a concrete file or directory path beneath the workspace root",
            ));
        }

        // Own design (`own-design`): Re-check the first concrete segment after stripping leading
        // `.` / empty segments so bypass spellings such as `./C:/Windows/System32`, `.\C:\foo`,
        // `./d:bar`, or `./scheme:path` cannot smuggle a Windows drive prefix or colon-prefixed
        // root past the raw prefix check (extends DSH `isAbsoluteWorkspacePath`).
        if has_drive_or_colon(normalized[0]) {
            return Err(HarnessError::new(
                ErrorCode::InvalidPath,
                "relative path whose first normalized segment has no Windows drive prefix or ':'",
                format!("{input:?}"),
                "harness-types::path::SafePath::new",
                "remove the drive prefix or ':' from the leading path segment",
            ));
        }

        Ok(Self(normalized.join("/")))
    }

    /// Join another validated relative path beneath `self`.
    pub fn join(&self, child: impl AsRef<str>) -> Result<Self, HarnessError> {
        let child_safe = Self::new(child)?;
        Ok(Self(format!("{}/{}", self.0, child_safe.0)))
    }

    /// Return the parent relative path, or `None` for a single-segment top-level entry.
    pub fn parent(&self) -> Option<Self> {
        let (dir, _) = self.0.rsplit_once('/')?;
        Some(Self(dir.to_owned()))
    }

    /// Borrow the canonical `/`-separated relative path string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// View the canonical relative path as a `&std::path::Path`.
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Consume `self` and return the canonical relative path string.
    pub fn into_inner(self) -> String {
        self.0
    }
}

/// Mirrors DSH `isAbsoluteWorkspacePath` in `upstream/dsh/packages/util/workspace-path/src/index.ts`,
/// additionally rejecting single leading `\` and drive-relative `C:foo` spellings.
fn is_absolute_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return true;
    }
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Checks whether a normalized leading segment carries a Windows drive prefix (`C:`, `d:bar`)
/// or any colon (`:`), closing `./C:/...`, `.\C:\...`, and `./d:bar` normalization bypasses.
fn has_drive_or_colon(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        || segment.contains(':')
}

impl fmt::Display for SafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SafePath {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<Path> for SafePath {
    fn as_ref(&self) -> &Path {
        self.as_path()
    }
}

impl FromStr for SafePath {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for SafePath {
    type Error = HarnessError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for SafePath {
    type Error = HarnessError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_normalizes_valid_relative_paths() {
        let p = SafePath::new("sessions/s1.jsonl").unwrap();
        assert_eq!(p.as_str(), "sessions/s1.jsonl");
        assert_eq!(p.to_string(), "sessions/s1.jsonl");
        assert_eq!(p.parent().unwrap().as_str(), "sessions");
        assert_eq!(p.parent().unwrap().parent(), None);

        let normalized = SafePath::new("./a//./b\\c.txt").unwrap();
        assert_eq!(normalized.as_str(), "a/b/c.txt");

        let joined = SafePath::new("dir").unwrap().join("sub/file.log").unwrap();
        assert_eq!(joined.as_str(), "dir/sub/file.log");

        // Names containing dots that are not `..` remain valid.
        let dotted = SafePath::new("..hidden/file..v1.txt").unwrap();
        assert_eq!(dotted.as_str(), "..hidden/file..v1.txt");
    }

    #[test]
    fn rejects_absolute_paths() {
        for bad in [
            "/",
            "/etc/passwd",
            "\\windows\\system32",
            "\\\\server\\share\\file",
            "C:\\Users\\test",
            "C:/Users/test",
            "d:relative.txt",
        ] {
            let err = SafePath::new(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidPath, "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn rejects_dot_prefixed_drive_and_colon_segments_after_normalization() {
        for bad in [
            "./C:/Windows/System32",
            ".\\C:\\foo",
            "./d:bar",
            "././c:",
            ".//D:/secret.txt",
            "./file:/etc/passwd",
            ":leading-colon",
        ] {
            let err = SafePath::new(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidPath, "expected rejection for {bad:?}");
        }

        let base = SafePath::new("logs").unwrap();
        assert_eq!(
            base.join("./C:/Windows/System32").unwrap_err().code,
            ErrorCode::InvalidPath
        );
        assert_eq!(
            base.join(".\\C:\\foo").unwrap_err().code,
            ErrorCode::InvalidPath
        );
        assert_eq!(
            base.join("./d:bar").unwrap_err().code,
            ErrorCode::InvalidPath
        );
    }

    #[test]
    fn rejects_parent_traversal_and_empty_or_nul_paths() {
        for bad in [
            "",
            ".",
            "./.",
            "..",
            "../secret",
            "a/../b",
            "a/b/..",
            "a\\..\\b",
            "good\0bad",
        ] {
            let err = SafePath::new(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidPath, "expected rejection for {bad:?}");
        }

        let base = SafePath::new("logs").unwrap();
        assert_eq!(base.join("../escape").unwrap_err().code, ErrorCode::InvalidPath);
        assert_eq!(base.join("/abs").unwrap_err().code, ErrorCode::InvalidPath);
    }
}
