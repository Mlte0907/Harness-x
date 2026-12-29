//! Metadata-only depth<=2 skill root snapshot and relevance filtering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:752-783`
//!     (`resolveRootWatchMode`: `preserveRootLink` when `followSymlinks === false`
//!     and root is a symlink; absent root detection)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:785-803`
//!     (`isRelevantWatchEvent`: root `addDir`/`unlinkDir`, `.system` ignored when
//!     `skipSystem`, depth-1 directories and `.md` files, depth-2 `SKILL.md` files)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 bounded entry scanning with
//!     explicit `truncated` marker, checked arithmetic, zero `unwrap`/`expect`/`panic`,
//!     metadata-only `stat`/`lstat` with zero file-content reads)

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, Metadata};
use std::io::ErrorKind;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Bar v2 maximum number of direct directory entries inspected per skill root
/// during one snapshot pass.
pub const MAX_ENTRIES_PER_ROOT: usize = 4_096;

/// Epoch-relative timestamp extracted from `Metadata::modified` without panicking
/// on pre-1970 timestamps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileTimestamp {
    /// `true` when at or after `UNIX_EPOCH`, `false` when before `UNIX_EPOCH`.
    after_epoch: bool,
    secs: u64,
    nanos: u32,
}

impl FileTimestamp {
    fn from_system_time(time: SystemTime) -> Self {
        match time.duration_since(UNIX_EPOCH) {
            Ok(dur) => Self {
                after_epoch: true,
                secs: dur.as_secs(),
                nanos: dur.subsec_nanos(),
            },
            Err(err) => {
                let dur = err.duration();
                Self {
                    after_epoch: false,
                    secs: dur.as_secs(),
                    nanos: dur.subsec_nanos(),
                }
            }
        }
    }
}

/// Metadata-only file fingerprint (`len` + `mtime`; never reads file contents).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileMetaFingerprint {
    len: u64,
    mtime: Option<FileTimestamp>,
}

impl FileMetaFingerprint {
    fn from_metadata(meta: &Metadata) -> Self {
        Self {
            len: meta.len(),
            mtime: meta.modified().ok().map(FileTimestamp::from_system_time),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonDirKind {
    File,
    Other,
}

/// Relevant depth-1 entry recorded in a root snapshot (`index.ts:785-803`).
///
/// Irrelevant entries (depth-1 non-`.md` files and depth-2 non-`SKILL.md` files)
/// are intentionally omitted, and directory `mtime` is NOT hashed so touching
/// unrelated files inside a root or skill directory does not cause false-positive
/// invalidations.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum ChildRecord {
    /// Depth-1 directory plus optional metadata fingerprint of its direct `SKILL.md` file.
    Dir {
        skill_md: Option<FileMetaFingerprint>,
    },
    /// Depth-1 `.md` regular file.
    MarkdownFile(FileMetaFingerprint),
    /// Depth-1 `.md` symlink recorded by `lstat` alone when `follow_symlinks == false`.
    MarkdownSymlink(FileMetaFingerprint),
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum RootPresence {
    /// Root path (or its target when `follow_symlinks == true`) does not exist.
    Absent,
    /// Root is a symbolic link and `follow_symlinks == false` (`preserveRootLink`,
    /// `index.ts:758-762`); only the link's own `lstat` metadata is recorded.
    Symlink(FileMetaFingerprint),
    /// Root exists and is not a directory.
    NonDir(NonDirKind),
    /// Root is an existing directory with bounded relevant depth<=2 entries.
    Dir {
        entries: BTreeMap<OsString, ChildRecord>,
        /// Set when the root directory contained more than `max_entries` direct entries.
        truncated: bool,
    },
    /// Non-absence IO failure probing the root (recorded by `ErrorKind` only).
    Error(ErrorKind),
}

/// Comparable metadata-only snapshot of a single watched skill root.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct RootSnapshot {
    pub(crate) presence: RootPresence,
}

impl RootSnapshot {
    #[cfg(test)]
    pub(crate) fn is_truncated(&self) -> bool {
        matches!(
            self.presence,
            RootPresence::Dir {
                truncated: true,
                ..
            }
        )
    }
}

/// Capture a bounded metadata-only snapshot of `root_path` using [`MAX_ENTRIES_PER_ROOT`].
pub(crate) fn snapshot_root(
    root_path: &Path,
    skip_system: bool,
    follow_symlinks: bool,
) -> RootSnapshot {
    snapshot_root_with_limit(
        root_path,
        skip_system,
        follow_symlinks,
        MAX_ENTRIES_PER_ROOT,
    )
}

pub(crate) fn snapshot_root_with_limit(
    root_path: &Path,
    skip_system: bool,
    follow_symlinks: bool,
    max_entries: usize,
) -> RootSnapshot {
    let presence = probe_root_presence(root_path, skip_system, follow_symlinks, max_entries);
    RootSnapshot { presence }
}

fn probe_root_presence(
    root_path: &Path,
    skip_system: bool,
    follow_symlinks: bool,
    max_entries: usize,
) -> RootPresence {
    let meta = if follow_symlinks {
        match fs::metadata(root_path) {
            Ok(m) => m,
            Err(err) if is_absent_io_error(&err) => return RootPresence::Absent,
            Err(err) => return RootPresence::Error(err.kind()),
        }
    } else {
        let lmeta = match fs::symlink_metadata(root_path) {
            Ok(m) => m,
            Err(err) if is_absent_io_error(&err) => return RootPresence::Absent,
            Err(err) => return RootPresence::Error(err.kind()),
        };
        if lmeta.file_type().is_symlink() {
            // `resolveRootWatchMode` preserveRootLink projection (`index.ts:758-762`):
            // record only the symlink's own lstat metadata; do not traverse target.
            return RootPresence::Symlink(FileMetaFingerprint::from_metadata(&lmeta));
        }
        lmeta
    };

    if !meta.is_dir() {
        let kind = if meta.is_file() {
            NonDirKind::File
        } else {
            NonDirKind::Other
        };
        return RootPresence::NonDir(kind);
    }

    let read_dir = match fs::read_dir(root_path) {
        Ok(rd) => rd,
        Err(err) if is_absent_io_error(&err) => return RootPresence::Absent,
        Err(err) => return RootPresence::Error(err.kind()),
    };

    let mut entries = BTreeMap::new();
    let mut scanned: usize = 0;
    let mut truncated = false;

    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        if scanned >= max_entries {
            truncated = true;
            break;
        }
        scanned = match scanned.checked_add(1) {
            Some(next) => next,
            None => {
                truncated = true;
                break;
            }
        };

        let name = entry.file_name();
        if skip_system && name == OsStr::new(".system") {
            continue;
        }

        let entry_path = entry.path();
        if let Some(record) = probe_depth_one_entry(&entry_path, &name, follow_symlinks) {
            entries.insert(name, record);
        }
    }

    RootPresence::Dir { entries, truncated }
}

fn probe_depth_one_entry(
    entry_path: &Path,
    name: &OsStr,
    follow_symlinks: bool,
) -> Option<ChildRecord> {
    let meta = if follow_symlinks {
        fs::metadata(entry_path).ok()?
    } else {
        fs::symlink_metadata(entry_path).ok()?
    };

    if !follow_symlinks && meta.file_type().is_symlink() {
        return if ends_with_md(name) {
            Some(ChildRecord::MarkdownSymlink(
                FileMetaFingerprint::from_metadata(&meta),
            ))
        } else {
            None
        };
    }

    if meta.is_dir() {
        let skill_md = probe_skill_md(&entry_path.join("SKILL.md"), follow_symlinks);
        return Some(ChildRecord::Dir { skill_md });
    }

    if meta.is_file() && ends_with_md(name) {
        return Some(ChildRecord::MarkdownFile(
            FileMetaFingerprint::from_metadata(&meta),
        ));
    }

    None
}

fn probe_skill_md(skill_md_path: &Path, follow_symlinks: bool) -> Option<FileMetaFingerprint> {
    let meta = if follow_symlinks {
        fs::metadata(skill_md_path).ok()?
    } else {
        let lmeta = fs::symlink_metadata(skill_md_path).ok()?;
        if lmeta.file_type().is_symlink() {
            return Some(FileMetaFingerprint::from_metadata(&lmeta));
        }
        lmeta
    };

    // Upstream `isRelevantWatchEvent` (`index.ts:798-802`): depth-2 `SKILL.md`
    // matches file events (`event !== 'addDir' && event !== 'unlinkDir'`).
    if meta.is_file() {
        Some(FileMetaFingerprint::from_metadata(&meta))
    } else {
        None
    }
}

pub(crate) fn ends_with_md(name: &OsStr) -> bool {
    name.as_encoded_bytes().ends_with(b".md")
}

fn is_absent_io_error(err: &std::io::Error) -> bool {
    matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(label: &str) -> std::path::PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "harness-skill-host-snap-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn snapshot_entry_limit_sets_truncated_without_panic() {
        let dir = make_temp_dir("trunc");
        for i in 0..6 {
            let sub = dir.join(format!("skill-{i}"));
            fs::create_dir_all(&sub).expect("create subdir");
            fs::write(sub.join("SKILL.md"), "# skill\n").expect("write SKILL.md");
        }

        let bounded = snapshot_root_with_limit(&dir, false, true, 2);
        assert!(bounded.is_truncated());

        let full = snapshot_root_with_limit(&dir, false, true, 16);
        assert!(!full.is_truncated());

        let _ = fs::remove_dir_all(&dir);
    }
}
