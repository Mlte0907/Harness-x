//! Pure-`std` path normalization, confinement/escape rejection, display rules, and ordering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/workspace-changes/src/paths.ts:1-109`
//!     (`toPosix`, `isInside`, `temporaryRoots`, `canonicalPath`, `isTemporaryPath`,
//!     `displayPathOf`, `durablePathOf`, `compareDisplay`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/deliverables/workspace-changes/tests/paths.spec.ts:1-70`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (zero direct FS/OS
//!     calls; `canonical_path_with_resolver` and `dedup_temporary_roots` accept caller-injected
//!     symlink resolutions)
//!   - `upstream/blood-guide/traps.txt:19-28` (fail-closed `PathEscape` rejection on traversal
//!     above root, bounded component depth `MAX_PATH_DEPTH`, bounded byte length `MAX_PATH_BYTES`,
//!     UTF-16 code-unit `compare_display` matching JS `<`/`>`)

use std::cmp::Ordering;
use std::collections::BTreeSet;

use crate::error::{WorkspaceChangesError, WorkspaceChangesErrorCode};
use crate::types::{MAX_PATH_BYTES, MAX_PATH_DEPTH};

/// Convert backslashes to POSIX `/` separators (`paths.ts:11-13`).
pub fn to_posix(path: &str) -> String {
    if !path.contains('\\') {
        return path.to_owned();
    }
    path.replace('\\', "/")
}

fn validate_raw_path_bytes(path: &str, location: &'static str) -> Result<(), WorkspaceChangesError> {
    if path.is_empty() {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidPath,
            "path must not be empty",
            "non-empty path",
            "empty string",
            location,
            "provide a non-empty path",
        ));
    }
    if path.len() > MAX_PATH_BYTES {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "path exceeds MAX_PATH_BYTES",
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("{} bytes", path.len()),
            location,
            "shorten path within MAX_PATH_BYTES",
        ));
    }
    if path.as_bytes().contains(&0) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidPath,
            "path must not contain NUL bytes",
            "NUL-free path",
            "path containing NUL byte",
            location,
            "remove NUL bytes from path",
        ));
    }
    Ok(())
}

/// Normalize a POSIX absolute path lexically, failing closed on relative paths, NUL bytes,
/// traversal above `/`, overlong paths, or excessive depth.
pub fn normalize_absolute_path(path: &str) -> Result<String, WorkspaceChangesError> {
    const LOC: &str = "harness-workspace-changes::paths::normalize_absolute_path (paths.ts:21)";
    validate_raw_path_bytes(path, LOC)?;
    let posix = to_posix(path);
    if !posix.starts_with('/') {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidPath,
            "expected an absolute POSIX path",
            "path starting with '/'",
            "relative path",
            LOC,
            "supply an absolute path starting with '/'",
        ));
    }

    let mut stack: Vec<&str> = Vec::new();
    let mut visited_components: usize = 0;
    for comp in posix.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        visited_components = visited_components.saturating_add(1);
        if visited_components > MAX_PATH_DEPTH {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "path component depth exceeds MAX_PATH_DEPTH",
                format!("at most {MAX_PATH_DEPTH} components"),
                format!("more than {MAX_PATH_DEPTH} components"),
                LOC,
                "reduce path nesting depth",
            ));
        }
        if comp == ".." {
            if stack.pop().is_none() {
                return Err(WorkspaceChangesError::new(
                    WorkspaceChangesErrorCode::PathEscape,
                    "absolute path traverses above root '/'",
                    "path staying within '/'",
                    "parent traversal '..' above root",
                    LOC,
                    "remove escaping '..' segments",
                ));
            }
        } else {
            stack.push(comp);
        }
    }

    if stack.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", stack.join("/")))
    }
}

/// Normalize a relative path that MUST stay confined under a root (e.g. git repo-relative paths
/// from `diff-tree --numstat`, `ls-files`, or snapshot `excludes`).
///
/// Rejects absolute paths, Windows drive prefixes, empty paths, NUL bytes, `.` / `..` traversal
/// escaping or containing `..`, overlong paths, and excessive component depth (fail-closed).
pub fn normalize_confined_relative_path(rel: &str) -> Result<String, WorkspaceChangesError> {
    const LOC: &str =
        "harness-workspace-changes::paths::normalize_confined_relative_path (Bar v2)";
    validate_raw_path_bytes(rel, LOC)?;
    let posix = to_posix(rel);
    if posix.starts_with('/') || has_windows_drive_prefix(&posix) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::PathEscape,
            "confined relative path must not be absolute",
            "relative path inside root",
            "absolute path",
            LOC,
            "provide a relative path without leading '/' or drive prefix",
        ));
    }

    let mut parts: Vec<&str> = Vec::new();
    let mut visited_components: usize = 0;
    for comp in posix.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        visited_components = visited_components.saturating_add(1);
        if visited_components > MAX_PATH_DEPTH {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::LimitExceeded,
                "relative path depth exceeds MAX_PATH_DEPTH",
                format!("at most {MAX_PATH_DEPTH} components"),
                format!("more than {MAX_PATH_DEPTH} components"),
                LOC,
                "reduce path nesting depth",
            ));
        }
        if comp == ".." {
            return Err(WorkspaceChangesError::new(
                WorkspaceChangesErrorCode::PathEscape,
                "confined relative path must not contain '..' traversal",
                "confined relative path without '..'",
                "path containing '..' segment",
                LOC,
                "normalize path without parent traversal",
            ));
        }
        parts.push(comp);
    }

    if parts.is_empty() {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::InvalidPath,
            "confined relative path resolved to empty",
            "non-empty relative file path",
            "empty or '.'-only path",
            LOC,
            "specify a file path under the root",
        ));
    }

    Ok(parts.join("/"))
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Resolve a confined relative path under an absolute `root`, failing closed with `PathEscape`
/// if `rel` is absolute or contains `..` traversal.
pub fn resolve_under_root(root: &str, rel: &str) -> Result<String, WorkspaceChangesError> {
    let norm_root = normalize_absolute_path(root)?;
    let norm_rel = normalize_confined_relative_path(rel)?;
    let joined = if norm_root == "/" {
        format!("/{norm_rel}")
    } else {
        format!("{norm_root}/{norm_rel}")
    };
    if joined.len() > MAX_PATH_BYTES {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::LimitExceeded,
            "resolved path exceeds MAX_PATH_BYTES",
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("{} bytes", joined.len()),
            "harness-workspace-changes::paths::resolve_under_root (Bar v2)",
            "shorten path within MAX_PATH_BYTES",
        ));
    }
    if !is_inside(&norm_root, &joined) {
        return Err(WorkspaceChangesError::new(
            WorkspaceChangesErrorCode::PathEscape,
            "resolved path escaped confining root",
            "path inside root",
            "path outside root",
            "harness-workspace-changes::paths::resolve_under_root (Bar v2)",
            "keep relative paths inside root",
        ));
    }
    Ok(joined)
}

/// Resolve a possibly-relative path against `base_abs` (matching Node `path.resolve(base, target)`
/// for POSIX paths), failing closed on invalid paths or traversal above `/`.
pub fn resolve_posix(base_abs: &str, target: &str) -> Result<String, WorkspaceChangesError> {
    let norm_base = normalize_absolute_path(base_abs)?;
    validate_raw_path_bytes(target, "harness-workspace-changes::paths::resolve_posix")?;
    let posix_target = to_posix(target);
    if posix_target.starts_with('/') {
        normalize_absolute_path(&posix_target)
    } else if norm_base == "/" {
        normalize_absolute_path(&format!("/{posix_target}"))
    } else {
        normalize_absolute_path(&format!("{norm_base}/{posix_target}"))
    }
}

/// Compute the POSIX relative path from absolute directory `from` to absolute path `to`,
/// matching Node's `path.posix.relative(from, to)`.
pub fn relative_posix(from: &str, to: &str) -> Result<String, WorkspaceChangesError> {
    let norm_from = normalize_absolute_path(from)?;
    let norm_to = normalize_absolute_path(to)?;
    if norm_from == norm_to {
        return Ok(String::new());
    }

    let from_parts: Vec<&str> = norm_from.split('/').filter(|s| !s.is_empty()).collect();
    let to_parts: Vec<&str> = norm_to.split('/').filter(|s| !s.is_empty()).collect();

    let mut common = 0usize;
    while common < from_parts.len()
        && common < to_parts.len()
        && from_parts[common] == to_parts[common]
    {
        common += 1;
    }

    let up_count = from_parts.len().saturating_sub(common);
    let mut out = Vec::with_capacity(up_count.saturating_add(to_parts.len().saturating_sub(common)));
    for _ in 0..up_count {
        out.push("..");
    }
    for part in &to_parts[common..] {
        out.push(*part);
    }
    Ok(out.join("/"))
}

/// Whether `path` is `root` or lies under it (`paths.ts:21-24`).
///
/// Fails closed (`false`) if either path is invalid, relative, contains NUL, or exceeds bounds.
pub fn is_inside(root: &str, path: &str) -> bool {
    let Ok(rel) = relative_posix(root, path) else {
        return false;
    };
    rel.is_empty() || (rel != ".." && !rel.starts_with("../") && !rel.starts_with('/'))
}

/// Pure-logic `canonicalPath` (`paths.ts:48-61`, `paths.spec.ts:47-60`).
///
/// Walks ancestors of `path` calling `resolve_existing(ancestor) -> Option<String>` until an
/// existing ancestor resolves, then lexically joins the missing tail components. Stops before
/// resolving `/` alone so a path with no existing ancestor other than `/` keeps its original
/// normalized spelling. Bounded by `MAX_PATH_DEPTH`.
pub fn canonical_path_with_resolver<F>(
    path: &str,
    mut resolve_existing: F,
) -> Result<String, WorkspaceChangesError>
where
    F: FnMut(&str) -> Option<String>,
{
    let normalized = normalize_absolute_path(path)?;
    if normalized == "/" {
        return Ok(resolve_existing("/").unwrap_or(normalized));
    }

    let mut missing: Vec<String> = Vec::new();
    let mut head = normalized.clone();
    for _ in 0..=MAX_PATH_DEPTH {
        if let Some(real) = resolve_existing(&head) {
            let real_norm = normalize_absolute_path(&real)?;
            if missing.is_empty() {
                return Ok(real_norm);
            }
            let suffix = missing.join("/");
            let joined = if real_norm == "/" {
                format!("/{suffix}")
            } else {
                format!("{real_norm}/{suffix}")
            };
            return normalize_absolute_path(&joined);
        }

        let (parent, base) = split_parent_basename(&head);
        let (grandparent, _) = split_parent_basename(parent);
        // Mirrors `if (parent === head || dirname(parent) === parent) return path` (`paths.ts:56`).
        if parent == head || grandparent == parent {
            return Ok(normalized);
        }
        missing.insert(0, base.to_owned());
        head = parent.to_owned();
    }

    Err(WorkspaceChangesError::new(
        WorkspaceChangesErrorCode::LimitExceeded,
        "canonical path ancestor walk exceeded MAX_PATH_DEPTH",
        format!("depth <= {MAX_PATH_DEPTH}"),
        "depth exceeded",
        "harness-workspace-changes::paths::canonical_path_with_resolver (paths.ts:48-61)",
        "reduce path depth",
    ))
}

fn split_parent_basename(abs: &str) -> (&str, &str) {
    if abs == "/" {
        return ("/", "");
    }
    match abs.rfind('/') {
        Some(0) => ("/", &abs[1..]),
        Some(pos) => (&abs[..pos], &abs[pos + 1..]),
        None => (abs, ""),
    }
}

/// Deduplicate raw and canonical temporary root spellings (`paths.ts:33-40`, `paths.spec.ts:35-44`).
pub fn dedup_temporary_roots<F>(
    candidates: &[&str],
    mut resolve_existing: F,
) -> Result<Vec<String>, WorkspaceChangesError>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for &candidate in candidates {
        let raw = normalize_absolute_path(candidate)?;
        if seen.insert(raw.clone()) {
            out.push(raw.clone());
        }
        let canon = canonical_path_with_resolver(&raw, &mut resolve_existing)?;
        if seen.insert(canon.clone()) {
            out.push(canon);
        }
    }
    Ok(out)
}

/// Whether `path` lives under any temporary root (`paths.ts:68-70`).
pub fn is_temporary_path(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| is_inside(root, path))
}

/// Sort key and label of a changed file (`paths.ts:80-84`, `paths.spec.ts:19-26`).
///
/// Order of preference:
/// 1. Inside `cwd` or inside repository `root`: `relative_posix(cwd, absolute)`.
/// 2. Non-empty `home` and inside `home`: `~/<relative_posix(home, absolute)>`.
/// 3. Otherwise: POSIX absolute path.
pub fn display_path_of(
    absolute: &str,
    cwd: &str,
    root: &str,
    home: &str,
) -> Result<String, WorkspaceChangesError> {
    let norm_abs = normalize_absolute_path(absolute)?;
    let norm_cwd = normalize_absolute_path(cwd)?;
    let norm_root = normalize_absolute_path(root)?;

    if is_inside(&norm_cwd, &norm_abs) || is_inside(&norm_root, &norm_abs) {
        return relative_posix(&norm_cwd, &norm_abs);
    }
    if !home.is_empty() {
        let norm_home = normalize_absolute_path(home)?;
        if is_inside(&norm_home, &norm_abs) {
            let rel = relative_posix(&norm_home, &norm_abs)?;
            return Ok(format!("~/{rel}"));
        }
    }
    Ok(norm_abs)
}

/// Durable `path` field: relative inside `cwd`, absolute elsewhere (`paths.ts:92-94`,
/// `paths.spec.ts:28-33`).
pub fn durable_path_of(absolute: &str, cwd: &str) -> Result<String, WorkspaceChangesError> {
    let norm_abs = normalize_absolute_path(absolute)?;
    let norm_cwd = normalize_absolute_path(cwd)?;
    if is_inside(&norm_cwd, &norm_abs) {
        relative_posix(&norm_cwd, &norm_abs)
    } else {
        Ok(norm_abs)
    }
}

/// Code-unit order of display paths, matching JS `a.display < b.display` (`paths.ts:102-104`,
/// `paths.spec.ts:63-69`).
pub fn compare_display(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}
