//! Pure-`std` lexical path helpers for POSIX and Windows display/scope path handling.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/agent-instructions/src/render.ts:144-148,179-181,226-231`
//!     (`displayPathFunctions`, `isExecutionHostHomeDirectory`, `escapeProjectDisplayPath`)
//!   - `upstream/dsh/packages/context/agent-instructions/src/files.ts:112-115,283-319`
//!     (`executionHostHomeFiles`, `ancestorChain`, `descendantDirsBetween`, `relativeDisplay`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero filesystem/OS I/O; pure lexical operations)
//!   - `upstream/blood-guide/traps.txt:19-28` (depth caps and UTF-8-safe slicing; zero panics)

/// Maximum directory depth traversed by pure path helpers (DoS cap).
pub const MAX_PATH_DEPTH: usize = 64;

/// Maximum byte length accepted for a single path string (DoS cap).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Whether `path` is a POSIX absolute path (starts with `/`).
pub fn is_posix_absolute(path: &str) -> bool {
    path.starts_with('/')
}

/// Whether `path` matches Node `path.win32.isAbsolute(path)`:
/// starts with `/`, `\`, or `<ASCII letter>:<slash-or-backslash>`.
pub fn is_win32_absolute(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == b'/' || bytes[0] == b'\\' {
        return true;
    }
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\')
}

/// Whether `path` is Windows-style absolute (not starting with `/`, i.e., drive-rooted or UNC).
pub fn is_non_posix_win32_absolute(path: &str) -> bool {
    !is_posix_absolute(path) && is_win32_absolute(path)
}

/// Normalize a POSIX path lexically (collapses duplicate `/`, `.` and `..`).
/// Relative paths preserve leading `..`; empty input yields `"."`.
pub fn posix_normalize(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }
    let abs = path.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if let Some(&last) = stack.last() {
                if last != ".." {
                    stack.pop();
                    continue;
                }
            }
            if !abs {
                stack.push("..");
            }
        } else {
            stack.push(seg);
        }
    }
    if abs {
        if stack.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", stack.join("/"))
        }
    } else if stack.is_empty() {
        ".".to_owned()
    } else {
        stack.join("/")
    }
}

/// Join two POSIX path components lexically (`node:path.posix.join`).
pub fn posix_join(base: &str, child: &str) -> String {
    if base.is_empty() {
        return posix_normalize(child);
    }
    if child.is_empty() {
        return posix_normalize(base);
    }
    let mut combined = String::with_capacity(base.len().saturating_add(child.len()).saturating_add(1));
    combined.push_str(base);
    combined.push('/');
    combined.push_str(child);
    posix_normalize(&combined)
}

/// Resolve `target` against `base` using POSIX rules (`node:path.posix.resolve`).
pub fn posix_resolve(base: &str, target: &str) -> String {
    if is_posix_absolute(target) {
        posix_normalize(target)
    } else {
        posix_join(base, target)
    }
}

/// Return the parent directory of a POSIX path (`node:path.posix.dirname`).
pub fn posix_dirname(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    match trimmed.rfind('/') {
        None => ".".to_owned(),
        Some(0) => "/".to_owned(),
        Some(idx) => {
            let parent = trimmed[..idx].trim_end_matches('/');
            if parent.is_empty() && trimmed.starts_with('/') {
                "/".to_owned()
            } else {
                parent.to_owned()
            }
        }
    }
}

/// Return the final component of a POSIX path (`node:path.posix.basename`).
pub fn posix_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return "";
    }
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Compute POSIX `path.relative(from, to)` lexically.
pub fn posix_relative(from: &str, to: &str) -> String {
    let norm_from = posix_normalize(from);
    let norm_to = posix_normalize(to);
    if norm_from == norm_to {
        return String::new();
    }
    let from_parts: Vec<&str> = norm_from
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let to_parts: Vec<&str> = norm_to
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let mut common = 0usize;
    while common < from_parts.len()
        && common < to_parts.len()
        && from_parts[common] == to_parts[common]
    {
        common += 1;
    }
    let ups = from_parts.len().saturating_sub(common);
    let mut out: Vec<&str> = Vec::with_capacity(ups.saturating_add(to_parts.len().saturating_sub(common)));
    for _ in 0..ups {
        out.push("..");
    }
    for part in &to_parts[common..] {
        out.push(part);
    }
    out.join("/")
}

/// Join Windows path segments lexically (`node:path.win32.join` subset for home/scope paths).
pub fn win32_join(base: &str, child: &str) -> String {
    if base.is_empty() {
        return child.replace('/', "\\");
    }
    if child.is_empty() {
        return base.replace('/', "\\");
    }
    let left = base.replace('/', "\\");
    let right = child.replace('/', "\\");
    let left_trimmed = left.trim_end_matches('\\');
    let right_trimmed = right.trim_start_matches('\\');
    if left_trimmed.is_empty() {
        format!("\\{right_trimmed}")
    } else if right_trimmed.is_empty() {
        if left_trimmed.len() == 2 && left_trimmed.as_bytes()[1] == b':' {
            format!("{left_trimmed}\\")
        } else {
            left_trimmed.to_owned()
        }
    } else {
        format!("{left_trimmed}\\{right_trimmed}")
    }
}

/// Return the parent directory of a Windows path (`node:path.win32.dirname` subset).
pub fn win32_dirname(path: &str) -> String {
    if path.is_empty() {
        return ".".to_owned();
    }
    let trimmed = path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return "\\".to_owned();
    }
    // Drive root like "C:" after trimming trailing slashes
    if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        return format!("{trimmed}\\");
    }
    match trimmed.rfind(['/', '\\']) {
        None => ".".to_owned(),
        Some(0) => "\\".to_owned(),
        Some(idx) => {
            let prefix = &trimmed[..idx];
            if prefix.len() == 2
                && prefix.as_bytes()[0].is_ascii_alphabetic()
                && prefix.as_bytes()[1] == b':'
            {
                format!("{prefix}\\")
            } else {
                prefix.to_owned()
            }
        }
    }
}

/// Return the final component of a Windows path (`node:path.win32.basename` subset).
pub fn win32_basename(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        return "";
    }
    match trimmed.rfind(['/', '\\']) {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

/// Dispatch `dirname` matching `displayPathFunctions(path)` (`render.ts:144-148`).
pub fn display_dirname(path: &str) -> String {
    if is_posix_absolute(path) {
        posix_dirname(path)
    } else if is_win32_absolute(path) {
        win32_dirname(path)
    } else {
        posix_dirname(path)
    }
}

/// Dispatch `basename` matching `displayPathFunctions(path)` (`render.ts:144-148`).
pub fn display_basename(path: &str) -> &str {
    if is_posix_absolute(path) {
        posix_basename(path)
    } else if is_win32_absolute(path) {
        win32_basename(path)
    } else {
        posix_basename(path)
    }
}

/// Dispatch `join` matching `displayPathFunctions(dir)` (`render.ts:144-148`).
pub fn display_join(dir: &str, child: &str) -> String {
    if is_posix_absolute(dir) {
        posix_join(dir, child)
    } else if is_win32_absolute(dir) {
        win32_join(dir, child)
    } else {
        posix_join(dir, child)
    }
}

/// Count path depth segments (excluding empty segments and `.`).
pub fn path_depth(path: &str) -> usize {
    path.split(['/', '\\'])
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .count()
}
