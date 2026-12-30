//! Local filesystem skill root discovery and [`FileSystemSkillProvider`].
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/discover.ts:1-305`
//!     (`FileSystemSkillSource`, `SkillDiscoveryRootSpec`, `SkillDiscoveryRequest`,
//!     `SkillDiscoveryEntry`, `SkillDiscoveryRootResult`, `SkillDiscoveryResult`,
//!     `scanSkillRoots`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:46-58,162-337,885-955`
//!     (`PROJECT_DSH_RANK`..`USER_AGENTS_RANK`, `SOURCE_RANKS`, `FileSystemSkillProvider`,
//!     `collectDiscoveredCandidates`, `buildSkillCandidate`, `directoryBase`, `parseSkillFile`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (all filesystem
//!     operations route through injected `Arc<dyn harness_fs::FileSystem>`, zero direct `std::fs`
//!     calls inside `harness-skill`)
//! - **Own design (`own-design`)**:
//!   - Pure synchronous `scan_skill_roots` and `FileSystemSkillProvider` backed by `harness_fs::FileSystem`.
//!   - Host polling watcher (`SkillWatchManager`) and Cordis `fs/observed` /
//!     `skill-filesystem` assembly live in `harness-skill-host`; `execHosts`
//!     remote daemon discovery (`discoverExecHostRoots` / `execHostHomeRoots`)
//!     and `agent/pre-step` hook remain deferred.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use harness_fs::{FileSystem, FsEntryType, FsError, FsErrorCode, FsResolveOptions};

use crate::error::SkillError;
use crate::frontmatter::parse_skill_content;
use crate::seam::{
    SkillCandidate, SkillDefinition, SkillLocator, SkillLookupOptions, SkillProvider,
    SkillProviderObservation, SkillResourceBase, SkillSource, SkillSummary, BUNDLED_SKILL_RANK,
};

/// Precedence rank for `<projectRoot>/.dsh/skills` (`skill-filesystem/src/index.ts:46`).
pub const PROJECT_DSH_RANK: i32 = 100;
/// Precedence rank for `<projectRoot>/.agents/skills` (`skill-filesystem/src/index.ts:47`).
pub const PROJECT_AGENTS_RANK: i32 = 200;
/// Precedence rank for explicit custom skill roots (`skill-filesystem/src/index.ts:48`).
pub const CUSTOM_RANK: i32 = 300;
/// Precedence rank for `<dshHome>/skills` (`skill-filesystem/src/index.ts:49`).
pub const USER_DSH_RANK: i32 = 400;
/// Precedence rank for `<agentsHome>/skills` (`skill-filesystem/src/index.ts:50`).
pub const USER_AGENTS_RANK: i32 = 500;

/// Per-entry unit overhead used by [`scan_skill_roots`] when bounding total response size
/// (`upstream/dsh/packages/skill/skill-filesystem/src/discover.ts:125`).
pub const DISCOVERY_ENTRY_OVERHEAD_UNITS: usize = 128;

/// Skill sources produced by filesystem root discovery
/// (`upstream/dsh/packages/skill/skill-filesystem/src/discover.ts:16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileSystemSkillSource {
    ProjectDsh,
    ProjectAgents,
    Custom,
    UserDsh,
    UserAgents,
    Bundled,
}

impl FileSystemSkillSource {
    /// Precedence rank matching `SOURCE_RANKS` (`skill-filesystem/src/index.ts:51-58`).
    pub const fn rank(self) -> i32 {
        match self {
            Self::ProjectDsh => PROJECT_DSH_RANK,
            Self::ProjectAgents => PROJECT_AGENTS_RANK,
            Self::Custom => CUSTOM_RANK,
            Self::UserDsh => USER_DSH_RANK,
            Self::UserAgents => USER_AGENTS_RANK,
            Self::Bundled => BUNDLED_SKILL_RANK,
        }
    }

    /// Convert to registry-level [`SkillSource`].
    pub const fn to_skill_source(self) -> SkillSource {
        match self {
            Self::ProjectDsh => SkillSource::ProjectDsh,
            Self::ProjectAgents => SkillSource::ProjectAgents,
            Self::Custom => SkillSource::Custom,
            Self::UserDsh => SkillSource::UserDsh,
            Self::UserAgents => SkillSource::UserAgents,
            Self::Bundled => SkillSource::Bundled,
        }
    }
}

/// One explicit skill root to scan (`discover.ts:22-29`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscoveryRootSpec {
    pub source: FileSystemSkillSource,
    pub path: PathBuf,
    /// Whether to skip the `.system` child entry (true for `user-dsh`).
    pub skip_system: bool,
}

/// Request passed to [`scan_skill_roots`] (`discover.ts:32-39`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SkillDiscoveryRequest {
    /// Working directory from which to locate `.git` and scan `.dsh/skills` and `.agents/skills`.
    pub project_cwd: Option<PathBuf>,
    /// Explicit roots to scan (appended after project roots when `project_cwd` is also set).
    pub roots: Vec<SkillDiscoveryRootSpec>,
    /// When true, only resolve root paths without listing or reading files.
    pub resolve_only: bool,
}

/// One discovered skill file or per-file read warning (`discover.ts:55-68`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkillDiscoveryEntry {
    File {
        locator_path: String,
        directory: String,
        resolved_path: String,
        content: String,
    },
    Warning {
        locator_path: String,
        message: String,
    },
}

/// Outcome of scanning one skill root (`discover.ts:71-80`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscoveryRootResult {
    pub source: FileSystemSkillSource,
    pub path: PathBuf,
    pub error: Option<String>,
    pub entries: Vec<SkillDiscoveryEntry>,
}

/// Result returned by [`scan_skill_roots`] (`discover.ts:83-86`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkillDiscoveryResult {
    pub roots: Vec<SkillDiscoveryRootResult>,
}

fn is_absent_fs_error(err: &FsError) -> bool {
    matches!(
        err.code,
        FsErrorCode::NotFound | FsErrorCode::NotDirectory
    )
}

fn check_abort_flag(abort: Option<&AtomicBool>) -> Result<(), SkillError> {
    if abort.is_some_and(|f| f.load(std::sync::atomic::Ordering::Relaxed)) {
        return Err(SkillError::read_failed(
            "non-aborted skill root discovery",
            "skill discovery aborted by caller signal",
            "harness-skill::filesystem::scan_skill_roots (upstream: packages/skill/skill-filesystem/src/discover.ts:165)",
            "retry with a fresh non-aborted signal",
        ));
    }
    Ok(())
}

fn has_git_marker(fs: &dyn FileSystem, dir: &Path, abort: Option<&AtomicBool>) -> bool {
    let marker = dir.join(".git");
    let opts = FsResolveOptions {
        cwd: None,
        abort: None,
    };
    let Ok(target) = fs.resolve(&marker.to_string_lossy(), &opts) else {
        return false;
    };
    matches!(fs.stat(&target, abort), Ok(Some(_)))
}

/// Resolve optional project roots from `.git` and scan skill roots in one pass
/// (`upstream/dsh/packages/skill/skill-filesystem/src/discover.ts:121-305`).
pub fn scan_skill_roots(
    request: &SkillDiscoveryRequest,
    fs: &dyn FileSystem,
    base_cwd: &Path,
    abort: Option<&AtomicBool>,
    max_message_bytes: Option<usize>,
) -> Result<SkillDiscoveryResult, SkillError> {
    let max_units = max_message_bytes.map(|b| b.saturating_sub(4096) / 2);
    let mut used_units = 0usize;

    let mut specs: Vec<SkillDiscoveryRootSpec> = Vec::new();
    if let Some(ref project_cwd) = request.project_cwd {
        let start = if project_cwd.is_absolute() {
            project_cwd.clone()
        } else {
            base_cwd.join(project_cwd)
        };
        let mut project_root = start.clone();
        let mut current = start;
        loop {
            check_abort_flag(abort)?;
            if has_git_marker(fs, &current, abort) {
                project_root = current;
                break;
            }
            let Some(parent) = current.parent() else {
                break;
            };
            if parent == current {
                break;
            }
            current = parent.to_path_buf();
        }
        check_abort_flag(abort)?;
        specs.push(SkillDiscoveryRootSpec {
            source: FileSystemSkillSource::ProjectDsh,
            path: project_root.join(".dsh").join("skills"),
            skip_system: false,
        });
        specs.push(SkillDiscoveryRootSpec {
            source: FileSystemSkillSource::ProjectAgents,
            path: project_root.join(".agents").join("skills"),
            skip_system: false,
        });
    }
    specs.extend(request.roots.iter().cloned());

    if request.resolve_only {
        return Ok(SkillDiscoveryResult {
            roots: specs
                .into_iter()
                .map(|s| SkillDiscoveryRootResult {
                    source: s.source,
                    path: s.path,
                    error: None,
                    entries: Vec::new(),
                })
                .collect(),
        });
    }

    let resolve_opts = FsResolveOptions {
        cwd: None,
        abort: None,
    };
    let mut roots = Vec::with_capacity(specs.len());

    for spec in specs {
        check_abort_flag(abort)?;
        let mut entries: Vec<SkillDiscoveryEntry> = Vec::new();
        let root_start_units = used_units;
        let mut root_error: Option<String> = None;

        let spec_path_str = spec.path.to_string_lossy().into_owned();
        let listed = match fs
            .resolve(&spec_path_str, &resolve_opts)
            .and_then(|root_target| fs.list_dir(&root_target, abort))
        {
            Ok(list) => list,
            Err(err) if is_absent_fs_error(&err) => {
                roots.push(SkillDiscoveryRootResult {
                    source: spec.source,
                    path: spec.path,
                    error: None,
                    entries,
                });
                continue;
            }
            Err(err) => {
                check_abort_flag(abort)?;
                roots.push(SkillDiscoveryRootResult {
                    source: spec.source,
                    path: spec.path,
                    error: Some(format!("{}: {}", err.code.as_str(), err.message)),
                    entries: Vec::new(),
                });
                continue;
            }
        };

        let mut sorted = listed;
        sorted.sort_by(|a, b| a.name.cmp(&b.name));

        for dir_entry in sorted {
            check_abort_flag(abort)?;
            if spec.skip_system && dir_entry.name == ".system" {
                continue;
            }

            let locator: Option<(String, String)> = match dir_entry.entry_type {
                FsEntryType::Directory => {
                    let skill_md = Path::new(&dir_entry.target.display_path).join("SKILL.md");
                    Some((
                        skill_md.to_string_lossy().into_owned(),
                        dir_entry.target.display_path.clone(),
                    ))
                }
                FsEntryType::File if dir_entry.name.ends_with(".md") => Some((
                    dir_entry.target.display_path.clone(),
                    spec_path_str.clone(),
                )),
                _ => None,
            };
            let Some((locator_path, directory)) = locator else {
                continue;
            };

            let target = match fs.resolve(&locator_path, &resolve_opts) {
                Ok(t) => t,
                Err(err) if is_absent_fs_error(&err) => continue,
                Err(err) => {
                    check_abort_flag(abort)?;
                    root_error = Some(format!("{}: {}", err.code.as_str(), err.message));
                    break;
                }
            };
            check_abort_flag(abort)?;

            let info = match fs.stat(&target, abort) {
                Ok(i) => i,
                Err(err) if is_absent_fs_error(&err) => continue,
                Err(err) => {
                    check_abort_flag(abort)?;
                    root_error = Some(format!("{}: {}", err.code.as_str(), err.message));
                    break;
                }
            };
            let Some(info) = info else {
                continue;
            };
            if info.entry_type != FsEntryType::File {
                continue;
            }

            if let (Some(limit), Some(size)) = (max_units, info.size) {
                let remaining = limit.saturating_sub(used_units);
                if size > remaining as u64 {
                    root_error = Some(format!(
                        "cannot read \"{locator_path}\": {size} bytes exceeds the {remaining}-byte limit"
                    ));
                    break;
                }
            }

            let resolved_path = fs.process_path(&target);
            let content = match fs.read_text(&target, abort) {
                Ok(text) => text,
                Err(err) if is_absent_fs_error(&err) => continue,
                Err(err) if err.code == FsErrorCode::NotText => {
                    let warning_msg = format!(
                        "failed to read text file at {}: {}",
                        target.display_path, err.message
                    );
                    let units =
                        locator_path.len() + warning_msg.len() + DISCOVERY_ENTRY_OVERHEAD_UNITS;
                    if let Some(limit) = max_units {
                        if used_units.saturating_add(units) > limit {
                            root_error = Some(format!(
                                "cannot read \"{locator_path}\": skill discovery response exceeds the {limit}-unit limit"
                            ));
                            break;
                        }
                        used_units += units;
                    }
                    entries.push(SkillDiscoveryEntry::Warning {
                        locator_path,
                        message: warning_msg,
                    });
                    continue;
                }
                Err(err) => {
                    check_abort_flag(abort)?;
                    root_error = Some(format!("{}: {}", err.code.as_str(), err.message));
                    break;
                }
            };
            check_abort_flag(abort)?;

            let file_units = locator_path.len()
                + directory.len()
                + resolved_path.len()
                + content.len()
                + DISCOVERY_ENTRY_OVERHEAD_UNITS;
            if let Some(limit) = max_units {
                if used_units.saturating_add(file_units) > limit {
                    root_error = Some(format!(
                        "cannot read \"{locator_path}\": skill discovery response exceeds the {limit}-unit limit"
                    ));
                    break;
                }
                used_units += file_units;
            }
            entries.push(SkillDiscoveryEntry::File {
                locator_path,
                directory,
                resolved_path,
                content,
            });
        }

        if root_error.is_some() {
            used_units = root_start_units;
            roots.push(SkillDiscoveryRootResult {
                source: spec.source,
                path: spec.path,
                error: root_error,
                entries: Vec::new(),
            });
        } else {
            roots.push(SkillDiscoveryRootResult {
                source: spec.source,
                path: spec.path,
                error: None,
                entries,
            });
        }
    }

    Ok(SkillDiscoveryResult { roots })
}

/// Configuration for [`FileSystemSkillProvider`]
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:68-109`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileSystemSkillConfig {
    /// Unique provider name (defaults to `"filesystem"`).
    pub provider_name: String,
    /// Whether project and user roots are included around custom roots (defaults to `true`).
    pub include_default_roots: bool,
    /// DeepSeek Harness config root (`<dshHome>/skills`).
    pub dsh_home: Option<PathBuf>,
    /// Shared agent config root (`<agentsHome>/skills`).
    pub agents_home: Option<PathBuf>,
    /// Additional skill roots scanned after project roots and before user roots.
    pub custom_skill_dirs: Vec<PathBuf>,
    /// Optional bundled skill root (`rank = 600`).
    pub bundled_skill_dir: Option<PathBuf>,
    /// Base working directory for resolving relative `cwd` (defaults to `"."`).
    pub base_cwd: PathBuf,
    /// Optional response size cap in bytes passed to [`scan_skill_roots`].
    pub max_message_bytes: Option<usize>,
}

impl Default for FileSystemSkillConfig {
    fn default() -> Self {
        Self {
            provider_name: "filesystem".to_owned(),
            include_default_roots: true,
            dsh_home: None,
            agents_home: None,
            custom_skill_dirs: Vec::new(),
            bundled_skill_dir: None,
            base_cwd: PathBuf::from("."),
            max_message_bytes: None,
        }
    }
}

/// Filesystem skill provider discovering project, custom, user, and bundled skill roots via an
/// injected [`harness_fs::FileSystem`]
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:162-337`).
pub struct FileSystemSkillProvider {
    fs: Arc<dyn FileSystem>,
    config: FileSystemSkillConfig,
    warnings: Mutex<Vec<String>>,
}

impl FileSystemSkillProvider {
    /// Construct a provider backed by `fs` and `config`.
    pub fn new(fs: Arc<dyn FileSystem>, config: FileSystemSkillConfig) -> Result<Self, SkillError> {
        if config.provider_name.is_empty() {
            return Err(SkillError::invalid_definition(
                "non-empty provider_name",
                "empty provider_name",
                "harness-skill::filesystem::FileSystemSkillProvider::new (upstream: packages/skill/skill-filesystem/src/index.ts:96)",
                "set provider_name to a non-empty string (default \"filesystem\")",
            ));
        }
        Ok(Self {
            fs,
            config,
            warnings: Mutex::new(Vec::new()),
        })
    }

    /// Drain non-fatal discovery/parse warnings (malformed frontmatter, skipped roots, binary files).
    pub fn drain_warnings(&self) -> Vec<String> {
        std::mem::take(&mut *self.warnings.lock().expect("warnings mutex poisoned"))
    }

    fn build_request(&self, cwd: Option<&Path>) -> SkillDiscoveryRequest {
        let project_cwd = if self.config.include_default_roots {
            cwd.map(Path::to_path_buf)
        } else {
            None
        };
        let mut roots: Vec<SkillDiscoveryRootSpec> = self
            .config
            .custom_skill_dirs
            .iter()
            .map(|p| SkillDiscoveryRootSpec {
                source: FileSystemSkillSource::Custom,
                path: p.clone(),
                skip_system: false,
            })
            .collect();

        if self.config.include_default_roots {
            if let Some(ref dsh_home) = self.config.dsh_home {
                roots.push(SkillDiscoveryRootSpec {
                    source: FileSystemSkillSource::UserDsh,
                    path: dsh_home.join("skills"),
                    skip_system: true,
                });
            }
            if let Some(ref agents_home) = self.config.agents_home {
                roots.push(SkillDiscoveryRootSpec {
                    source: FileSystemSkillSource::UserAgents,
                    path: agents_home.join("skills"),
                    skip_system: false,
                });
            }
        }
        if let Some(ref bundled) = self.config.bundled_skill_dir {
            roots.push(SkillDiscoveryRootSpec {
                source: FileSystemSkillSource::Bundled,
                path: bundled.clone(),
                skip_system: false,
            });
        }

        SkillDiscoveryRequest {
            project_cwd,
            roots,
            resolve_only: false,
        }
    }
}

impl SkillProvider for FileSystemSkillProvider {
    fn name(&self) -> &str {
        &self.config.provider_name
    }

    fn list(&self, options: &SkillLookupOptions) -> Result<SkillProviderObservation, SkillError> {
        let abort = options.abort.as_deref();
        check_abort_flag(abort)?;

        // Remote execution-host discovery is explicitly deferred (fail-closed incomplete).
        if let Some(ref host) = options.host {
            let mut warn = self.warnings.lock().expect("warnings mutex poisoned");
            warn.push(format!(
                "execution host \"{host}\" skill discovery is deferred; local roots only"
            ));
            return Ok(SkillProviderObservation::incomplete(Vec::new()));
        }

        let request = self.build_request(options.cwd.as_deref());
        let scanned = scan_skill_roots(
            &request,
            self.fs.as_ref(),
            &self.config.base_cwd,
            abort,
            self.config.max_message_bytes,
        )?;

        let mut complete = true;
        let mut candidates = Vec::new();
        let mut new_warnings = Vec::new();

        for root in scanned.roots {
            if let Some(err) = root.error {
                complete = false;
                new_warnings.push(format!(
                    "skill root \"{}\" skipped: {err}",
                    root.path.display()
                ));
                continue;
            }
            let rank = root.source.rank();
            let source = root.source.to_skill_source();
            for entry in root.entries {
                match entry {
                    SkillDiscoveryEntry::Warning {
                        locator_path,
                        message,
                    } => {
                        new_warnings.push(format!("skill file {locator_path} ignored: {message}"));
                    }
                    SkillDiscoveryEntry::File {
                        locator_path,
                        directory,
                        resolved_path,
                        content,
                    } => match parse_skill_content(&resolved_path, &content) {
                        Ok(parsed) => {
                            let resource_base = SkillResourceBase::Directory {
                                path: directory.clone(),
                                host: None,
                            };
                            candidates.push(SkillCandidate {
                                summary: SkillSummary {
                                    path: Some(parsed.path),
                                    name: parsed.name,
                                    description: parsed.description,
                                    when_to_use: parsed.when_to_use,
                                    invocation: parsed.invocation,
                                    source: source.clone(),
                                    provider: self.config.provider_name.clone(),
                                    resource_base: Some(resource_base),
                                },
                                rank,
                                locator: SkillLocator::File {
                                    path: locator_path,
                                    directory,
                                    host: None,
                                },
                                metadata: parsed.metadata,
                            });
                        }
                        Err(err) => {
                            new_warnings.push(format!(
                                "skill file {locator_path} ignored: {}",
                                err.found
                            ));
                        }
                    },
                }
            }
        }

        self.warnings
            .lock()
            .expect("warnings mutex poisoned")
            .extend(new_warnings);

        Ok(SkillProviderObservation {
            candidates,
            complete,
        })
    }

    fn get(
        &self,
        candidate: &SkillCandidate,
        options: &SkillLookupOptions,
    ) -> Result<Option<SkillDefinition>, SkillError> {
        let abort = options.abort.as_deref();
        check_abort_flag(abort)?;

        let SkillLocator::File {
            path,
            directory,
            host,
        } = &candidate.locator
        else {
            return Err(SkillError::invalid_definition(
                "SkillLocator::File for FileSystemSkillProvider::get",
                "non-file candidate locator",
                "harness-skill::filesystem::FileSystemSkillProvider::get",
                "pass a candidate originally returned by FileSystemSkillProvider::list",
            ));
        };

        if let Some(h) = host {
            return Err(SkillError::read_failed(
                "local filesystem skill locator",
                format!("remote execution host \"{h}\" read is deferred"),
                "harness-skill::filesystem::FileSystemSkillProvider::get",
                "read local skills or await exec-host integration",
            ));
        }

        let resolve_opts = FsResolveOptions {
            cwd: None,
            abort: None,
        };
        let target = match self.fs.resolve(path, &resolve_opts) {
            Ok(t) => t,
            Err(err) if is_absent_fs_error(&err) => return Ok(None),
            Err(err) => {
                return Err(SkillError::read_failed(
                    "resolvable skill file path",
                    format!("{}: {}", err.code.as_str(), err.message),
                    "harness-skill::filesystem::FileSystemSkillProvider::get (upstream: packages/skill/skill-filesystem/src/index.ts:1016-1057)",
                    "verify the skill file path and permissions",
                ));
            }
        };
        let info = match self.fs.stat(&target, abort) {
            Ok(i) => i,
            Err(err) if is_absent_fs_error(&err) => return Ok(None),
            Err(err) => {
                return Err(SkillError::read_failed(
                    "stat-able skill file",
                    format!("{}: {}", err.code.as_str(), err.message),
                    "harness-skill::filesystem::FileSystemSkillProvider::get",
                    "verify file permissions",
                ));
            }
        };
        let Some(info) = info else {
            return Ok(None);
        };
        if info.entry_type != FsEntryType::File {
            return Ok(None);
        }
        let resolved_path = self.fs.process_path(&target);
        let raw_content = match self.fs.read_text(&target, abort) {
            Ok(text) => text,
            Err(err) if is_absent_fs_error(&err) => return Ok(None),
            Err(err) if err.code == FsErrorCode::NotText => {
                self.warnings.lock().expect("warnings mutex poisoned").push(format!(
                    "skill file {path} ignored: failed to read text file at {}: {}",
                    target.display_path, err.message
                ));
                return Ok(None);
            }
            Err(err) => {
                return Err(SkillError::read_failed(
                    "readable UTF-8 skill file",
                    format!("{}: {}", err.code.as_str(), err.message),
                    "harness-skill::filesystem::FileSystemSkillProvider::get",
                    "ensure the skill file is valid UTF-8 and readable",
                ));
            }
        };

        let parsed = match parse_skill_content(&resolved_path, &raw_content) {
            Ok(p) => p,
            Err(err) => {
                self.warnings
                    .lock()
                    .expect("warnings mutex poisoned")
                    .push(format!("skill file {path} ignored: {}", err.found));
                return Ok(None);
            }
        };

        Ok(Some(SkillDefinition {
            summary: SkillSummary {
                path: Some(parsed.path),
                name: parsed.name,
                description: parsed.description,
                when_to_use: parsed.when_to_use,
                invocation: parsed.invocation,
                source: candidate.summary.source.clone(),
                provider: self.config.provider_name.clone(),
                resource_base: Some(SkillResourceBase::Directory {
                    path: directory.clone(),
                    host: None,
                }),
            },
            content: parsed.content,
            metadata: parsed.metadata,
        }))
    }
}
