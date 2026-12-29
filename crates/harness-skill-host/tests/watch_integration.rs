//! Integration tests for `harness-skill-host` (`M2-batch39` M2-090).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use harness_caps::Cap;
use harness_skill_host::{
    declared_caps, is_potential_skill_path, SkillHostErrorCode, SkillWatchConfig,
    SkillWatchManager, SkillWatchRoot, DEFAULT_WATCH_ENABLED, DEFAULT_WATCH_FOLLOW_SYMLINKS,
    DEFAULT_WATCH_MAX_PROJECTS, DEFAULT_WATCH_POLL_INTERVAL_MS,
    DEFAULT_WATCH_STABILITY_THRESHOLD_MS, MAX_PATH_BYTES, MAX_WATCH_MAX_PROJECTS,
    MAX_WATCH_POLL_INTERVAL_MS, MAX_WATCH_STABILITY_THRESHOLD_MS, MIN_WATCH_POLL_INTERVAL_MS,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "harness-skill-host-it-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn fast_config() -> SkillWatchConfig {
    SkillWatchConfig {
        enabled: true,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 8,
        follow_symlinks: true,
    }
}

fn wait_until(timeout: Duration, mut predicate: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        thread::sleep(Duration::from_millis(5));
    }
    predicate()
}

#[test]
fn defaults_and_declared_caps_match_spec() {
    let cfg = SkillWatchConfig::default();
    assert_eq!(cfg.enabled, DEFAULT_WATCH_ENABLED);
    assert!(cfg.enabled);
    assert_eq!(
        cfg.stability_threshold_ms,
        DEFAULT_WATCH_STABILITY_THRESHOLD_MS
    );
    assert_eq!(cfg.stability_threshold_ms, 200);
    assert_eq!(cfg.poll_interval_ms, DEFAULT_WATCH_POLL_INTERVAL_MS);
    assert_eq!(cfg.poll_interval_ms, 100);
    assert_eq!(cfg.max_projects, DEFAULT_WATCH_MAX_PROJECTS);
    assert_eq!(cfg.max_projects, 128);
    assert_eq!(cfg.follow_symlinks, DEFAULT_WATCH_FOLLOW_SYMLINKS);
    assert!(cfg.follow_symlinks);
    assert!(cfg.validate().is_ok());

    assert_eq!(declared_caps(), vec![Cap::Fs]);
}

#[test]
fn config_validation_rejects_out_of_bounds_fail_closed() {
    let cases = [
        (
            SkillWatchConfig {
                stability_threshold_ms: 0,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::InvalidConfig,
        ),
        (
            SkillWatchConfig {
                stability_threshold_ms: MAX_WATCH_STABILITY_THRESHOLD_MS + 1,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::LimitExceeded,
        ),
        (
            SkillWatchConfig {
                poll_interval_ms: 0,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::InvalidConfig,
        ),
        (
            SkillWatchConfig {
                poll_interval_ms: MIN_WATCH_POLL_INTERVAL_MS - 1,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::InvalidConfig,
        ),
        (
            SkillWatchConfig {
                poll_interval_ms: MAX_WATCH_POLL_INTERVAL_MS + 1,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::LimitExceeded,
        ),
        (
            SkillWatchConfig {
                max_projects: 0,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::InvalidConfig,
        ),
        (
            SkillWatchConfig {
                max_projects: MAX_WATCH_MAX_PROJECTS + 1,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::LimitExceeded,
        ),
        // Validation must still run even when `enabled == false` (`index.ts:735-750`).
        (
            SkillWatchConfig {
                enabled: false,
                max_projects: 0,
                ..SkillWatchConfig::default()
            },
            SkillHostErrorCode::InvalidConfig,
        ),
    ];

    for (cfg, expected_code) in cases {
        let err = SkillWatchManager::new(cfg, || {}).expect_err("must reject invalid config");
        assert_eq!(err.code, expected_code);
        assert!(!err.expected.is_empty());
        assert!(!err.found.is_empty());
        assert!(!err.location.is_empty());
        assert!(!err.fix_hint.is_empty());
        let harness_err = err.clone().into_harness_error();
        assert!(!harness_err.expected.is_empty());
    }
}

#[test]
fn debug_and_errors_never_echo_full_paths() {
    let secret_segment = "super_secret_tenant_directory_987654321";
    let root_path = PathBuf::from(format!("/tmp/{secret_segment}/skills"));
    let project_path = PathBuf::from(format!("/tmp/{secret_segment}/proj"));
    let root = SkillWatchRoot::new(&root_path).with_project_root(&project_path);

    let root_dbg = format!("{root:?}");
    assert!(!root_dbg.contains(secret_segment));

    let mgr = SkillWatchManager::new(
        SkillWatchConfig {
            enabled: false,
            ..fast_config()
        },
        || {},
    )
    .expect("create manager");
    mgr.observe_roots(&[root]).expect("observe root");

    let mgr_dbg = format!("{mgr:?}");
    assert!(!mgr_dbg.contains(secret_segment));

    let oversized = PathBuf::from(format!("/{secret_segment}/{}", "a".repeat(MAX_PATH_BYTES)));
    let err = mgr
        .observe_roots(&[SkillWatchRoot::new(oversized)])
        .expect_err("oversized path rejected");
    assert_eq!(err.code, SkillHostErrorCode::InvalidPath);
    assert!(!format!("{err:?}").contains(secret_segment));
    assert!(!format!("{err}").contains(secret_segment));

    mgr.close();
}

#[test]
fn invalid_root_paths_rejected_fail_closed() {
    let mgr = SkillWatchManager::new(
        SkillWatchConfig {
            enabled: false,
            ..fast_config()
        },
        || {},
    )
    .expect("create manager");

    let empty = mgr.observe_roots(&[SkillWatchRoot::new("")]);
    assert_eq!(empty.expect_err("empty").code, SkillHostErrorCode::InvalidPath);

    let nul = mgr.observe_roots(&[SkillWatchRoot::new("/tmp/bad\0root")]);
    assert_eq!(nul.expect_err("nul").code, SkillHostErrorCode::InvalidPath);

    let bad_proj = mgr.observe_roots(&[SkillWatchRoot::new("/tmp/ok").with_project_root("")]);
    assert_eq!(
        bad_proj.expect_err("empty project_root").code,
        SkillHostErrorCode::InvalidPath
    );

    assert_eq!(mgr.watched_root_count(), 0);
    mgr.close();
}

#[test]
fn add_and_modify_skill_md_trigger_invalidate() {
    let temp = TempDirGuard::new("add-mod");
    let root = temp.path().join("skills");
    fs::create_dir_all(&root).expect("create skills root");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(fast_config(), move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");

    // 1) Add nested <dir>/SKILL.md -> triggers invalidate.
    let skill_dir = root.join("deploy");
    fs::create_dir_all(&skill_dir).expect("create skill dir");
    let skill_md = skill_dir.join("SKILL.md");
    fs::write(&skill_md, "# deploy v1\n").expect("write SKILL.md");

    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 1),
        "expected invalidation after adding SKILL.md"
    );
    let after_add = count.load(Ordering::SeqCst);

    // 2) Modify SKILL.md -> triggers invalidate again.
    fs::write(&skill_md, "# deploy v2 with extended content\n").expect("modify SKILL.md");
    assert!(
        wait_until(Duration::from_millis(1500), || {
            count.load(Ordering::SeqCst) > after_add
        }),
        "expected invalidation after modifying SKILL.md"
    );
    let after_mod = count.load(Ordering::SeqCst);

    // 3) Add depth-1 .md file -> triggers invalidate.
    fs::write(root.join("quick.md"), "# quick\n").expect("write quick.md");
    assert!(
        wait_until(Duration::from_millis(1500), || {
            count.load(Ordering::SeqCst) > after_mod
        }),
        "expected invalidation after adding depth-1 .md file"
    );

    mgr.close();
}

#[test]
fn delete_root_and_create_missing_root_trigger_invalidate() {
    let temp = TempDirGuard::new("root-lifecycle");
    let root = temp.path().join("missing-skills");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(fast_config(), move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    // Observe a root that does not exist yet.
    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe missing root");
    thread::sleep(Duration::from_millis(80));
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // Missing -> created triggers invalidate.
    fs::create_dir_all(&root).expect("create root");
    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 1),
        "expected invalidation when missing root is created"
    );
    let after_create = count.load(Ordering::SeqCst);

    // Existing -> deleted triggers invalidate.
    fs::remove_dir_all(&root).expect("remove root");
    assert!(
        wait_until(Duration::from_millis(1500), || {
            count.load(Ordering::SeqCst) > after_create
        }),
        "expected invalidation when existing root is deleted"
    );

    mgr.close();
}

#[test]
fn irrelevant_files_do_not_trigger_invalidate() {
    let temp = TempDirGuard::new("irrelevant");
    let root = temp.path().join("skills");
    let existing_skill_dir = root.join("alpha");
    fs::create_dir_all(&existing_skill_dir).expect("create root and skill dir");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(fast_config(), move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");

    // Depth-1 non-.md file creation/modification/deletion.
    let notes = root.join("notes.txt");
    fs::write(&notes, "ignore me").expect("write notes.txt");
    fs::write(&notes, "ignore me longer").expect("modify notes.txt");
    // Depth-2 non-SKILL.md file inside existing directory.
    fs::write(existing_skill_dir.join("README.md"), "# readme\n").expect("write README.md");
    fs::write(existing_skill_dir.join("helper.txt"), "helper\n").expect("write helper.txt");

    thread::sleep(Duration::from_millis(140));
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "irrelevant depth-1 non-.md and depth-2 non-SKILL.md files must not invalidate"
    );

    mgr.close();
}

#[test]
fn skip_system_ignores_dot_system_subtree_while_false_detects_it() {
    let temp = TempDirGuard::new("skip-system");
    let skipped_root = temp.path().join("user-dsh");
    let watched_root = temp.path().join("custom");
    fs::create_dir_all(&skipped_root).expect("create skipped root");
    fs::create_dir_all(&watched_root).expect("create watched root");

    // 1) skip_system = true -> .system subtree changes ignored.
    let skip_count = Arc::new(AtomicUsize::new(0));
    let cb_skip = Arc::clone(&skip_count);
    let mgr_skip = SkillWatchManager::new(fast_config(), move || {
        cb_skip.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create skip manager");
    mgr_skip
        .observe_roots(&[SkillWatchRoot::new(&skipped_root).with_skip_system(true)])
        .expect("observe skipped root");

    let sys_dir = skipped_root.join(".system");
    fs::create_dir_all(&sys_dir).expect("create .system");
    fs::write(sys_dir.join("SKILL.md"), "# internal\n").expect("write .system/SKILL.md");

    thread::sleep(Duration::from_millis(140));
    assert_eq!(
        skip_count.load(Ordering::SeqCst),
        0,
        ".system subtree changes must be ignored when skip_system=true"
    );
    mgr_skip.close();

    // 2) skip_system = false -> .system subtree changes trigger invalidate.
    let watch_count = Arc::new(AtomicUsize::new(0));
    let cb_watch = Arc::clone(&watch_count);
    let mgr_watch = SkillWatchManager::new(fast_config(), move || {
        cb_watch.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create watch manager");
    mgr_watch
        .observe_roots(&[SkillWatchRoot::new(&watched_root).with_skip_system(false)])
        .expect("observe watched root");

    let watched_sys = watched_root.join(".system");
    fs::create_dir_all(&watched_sys).expect("create .system");
    fs::write(watched_sys.join("SKILL.md"), "# tracked\n").expect("write .system/SKILL.md");

    assert!(
        wait_until(Duration::from_millis(1500), || {
            watch_count.load(Ordering::SeqCst) >= 1
        }),
        ".system subtree changes must trigger when skip_system=false"
    );
    mgr_watch.close();
}

#[test]
fn debounce_coalesces_burst_writes_into_single_invalidation() {
    let temp = TempDirGuard::new("debounce");
    let root = temp.path().join("skills");
    let skill_dir = root.join("burst");
    fs::create_dir_all(&skill_dir).expect("create burst dir");

    let cfg = SkillWatchConfig {
        enabled: true,
        stability_threshold_ms: 80,
        poll_interval_ms: 10,
        max_projects: 4,
        follow_symlinks: true,
    };
    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(cfg, move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");

    // Rapid burst of writes spaced well below the 80ms stability threshold.
    let skill_md = skill_dir.join("SKILL.md");
    for i in 1..=4usize {
        fs::write(&skill_md, format!("# burst revision {}\n", "x".repeat(i * 10)))
            .expect("write burst revision");
        thread::sleep(Duration::from_millis(15));
    }

    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 1),
        "expected coalesced invalidation after burst stabilizes"
    );
    // Allow extra quiet window to verify no duplicate follow-up event fires.
    thread::sleep(Duration::from_millis(140));
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "burst writes within stability window must coalesce into exactly one invalidation"
    );

    mgr.close();
}

#[test]
fn close_and_dispose_prevent_late_callbacks() {
    let temp = TempDirGuard::new("close-quiesce");
    let root = temp.path().join("skills");
    fs::create_dir_all(&root).expect("create root");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(fast_config(), move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");
    assert!(mgr.is_polling_thread_running());

    // Trigger a change and immediately dispose/close before it can stabilize.
    fs::write(root.join("before_close.md"), "# before\n").expect("write before close");
    mgr.dispose();

    let count_after_dispose = count.load(Ordering::SeqCst);
    fs::write(root.join("after_close.md"), "# after\n").expect("write after close");
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        count.load(Ordering::SeqCst),
        count_after_dispose,
        "zero callbacks may arrive after dispose/close returns"
    );
}

#[test]
fn max_projects_lru_eviction_triggers_invalidate_and_respects_shared_owners() {
    let temp = TempDirGuard::new("lru");
    let p1 = temp.path().join("p1");
    let p2 = temp.path().join("p2");
    let p3 = temp.path().join("p3");
    let r1 = p1.join(".dsh/skills");
    let r2 = p2.join(".dsh/skills");
    let r3 = p3.join(".dsh/skills");
    let shared_overlap = temp.path().join("shared-skills");
    for d in [&r1, &r2, &r3, &shared_overlap] {
        fs::create_dir_all(d).expect("create dir");
    }

    let cfg = SkillWatchConfig {
        enabled: true,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 2,
        follow_symlinks: true,
    };
    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(cfg, move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");

    // Register shared_overlap as both a shared root and under p2.
    mgr.observe_roots(&[
        SkillWatchRoot::new(&shared_overlap),
        SkillWatchRoot::new(&r1).with_project_root(&p1),
    ])
    .expect("observe shared + p1");
    mgr.observe_roots(&[
        SkillWatchRoot::new(&r2).with_project_root(&p2),
        SkillWatchRoot::new(&shared_overlap).with_project_root(&p2),
    ])
    .expect("observe p2");
    assert_eq!(mgr.watched_project_count(), 2);
    assert_eq!(mgr.watched_root_count(), 3);
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // Touch p1 again so p2 becomes the least-recently-used project.
    mgr.observe_roots(&[SkillWatchRoot::new(&r1).with_project_root(&p1)])
        .expect("refresh p1");
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // Adding p3 must evict p2 (oldest), triggering invalidate once.
    // r2 (p2-only) is released, while shared_overlap remains retained by its shared owner.
    mgr.observe_roots(&[SkillWatchRoot::new(&r3).with_project_root(&p3)])
        .expect("observe p3 and evict p2");
    assert_eq!(mgr.watched_project_count(), 2);
    assert_eq!(mgr.watched_root_count(), 3);
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Mutating evicted r2 must NOT trigger invalidate.
    fs::write(r2.join("evicted.md"), "# ignored\n").expect("write in evicted r2");
    thread::sleep(Duration::from_millis(120));
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Mutating shared_overlap (still retained by shared owner) MUST trigger invalidate.
    fs::write(shared_overlap.join("kept.md"), "# still watched\n").expect("write shared");
    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 2),
        "shared owner must keep root alive after project eviction"
    );

    mgr.close();
}

#[test]
fn root_count_limit_fails_closed_without_partial_mutation() {
    let temp = TempDirGuard::new("root-limit");
    let cfg = SkillWatchConfig {
        enabled: false,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 1, // max_total_roots = 1 * 4 + 64 = 68
        follow_symlinks: true,
    };
    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(cfg, move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create manager");
    assert_eq!(mgr.max_total_roots(), 68);

    let initial = SkillWatchRoot::new(temp.path().join("r0"));
    mgr.observe_roots(&[initial]).expect("observe initial");
    assert_eq!(mgr.watched_root_count(), 1);

    // Attempt to add 68 more distinct shared roots -> total 69 > 68 -> must fail closed.
    let overflow: Vec<SkillWatchRoot> = (1..=68)
        .map(|i| SkillWatchRoot::new(temp.path().join(format!("r{i}"))))
        .collect();
    let err = mgr
        .observe_roots(&overflow)
        .expect_err("must reject overflow roots");
    assert_eq!(err.code, SkillHostErrorCode::LimitExceeded);
    assert_eq!(
        mgr.watched_root_count(),
        1,
        "failed observe_roots must not partially mutate retained roots"
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);

    mgr.close();
}

#[test]
fn observe_host_mutation_filters_relevant_and_irrelevant_paths() {
    let temp = TempDirGuard::new("host-mutation");
    let root = temp.path().join("skills");
    let dsh_root = temp.path().join("user-dsh-skills");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(
        SkillWatchConfig {
            enabled: true,
            ..fast_config()
        },
        move || {
            cb_count.fetch_add(1, Ordering::SeqCst);
        },
    )
    .expect("create manager");

    mgr.observe_roots(&[
        SkillWatchRoot::new(&root),
        SkillWatchRoot::new(&dsh_root).with_skip_system(true),
    ])
    .expect("observe roots");

    // Relevant: depth-1 .md
    mgr.observe_host_mutation(root.join("solo.md"));
    assert_eq!(count.load(Ordering::SeqCst), 1);

    // Relevant: depth-2 SKILL.md
    mgr.observe_host_mutation(root.join("deploy/SKILL.md"));
    assert_eq!(count.load(Ordering::SeqCst), 2);

    // Relevant with lexical dot-dot inside root
    mgr.observe_host_mutation(root.join("tmp/../deploy/SKILL.md"));
    assert_eq!(count.load(Ordering::SeqCst), 3);

    // Irrelevant: root itself, depth-1 non-.md, depth-2 non-SKILL.md, depth-3, outside, traversal escape, .system skipped, empty/NUL
    let ignored = [
        root.clone(),
        root.join("notes.txt"),
        root.join("deploy/README.md"),
        root.join("a/b/SKILL.md"),
        temp.path().join("outside/SKILL.md"),
        root.join("../outside.md"),
        dsh_root.join(".system/SKILL.md"),
        PathBuf::from(""),
        PathBuf::from("/tmp/bad\0/SKILL.md"),
    ];
    for path in &ignored {
        mgr.observe_host_mutation(path);
    }
    assert_eq!(count.load(Ordering::SeqCst), 3);

    // Direct helper check matches upstream `isPotentialSkillPath`.
    let dsh_spec = SkillWatchRoot::new(&dsh_root).with_skip_system(true);
    assert!(!is_potential_skill_path(
        &dsh_spec,
        &dsh_root.join(".system/SKILL.md")
    ));
    assert!(is_potential_skill_path(
        &dsh_spec,
        &dsh_root.join("custom/SKILL.md")
    ));

    mgr.close();
}

#[test]
fn enabled_false_does_not_poll_but_allows_host_mutation() {
    let temp = TempDirGuard::new("disabled");
    let root = temp.path().join("skills");
    fs::create_dir_all(&root).expect("create root");

    let cfg = SkillWatchConfig {
        enabled: false,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 4,
        follow_symlinks: true,
    };
    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(cfg, move || {
        cb_count.fetch_add(1, Ordering::SeqCst);
    })
    .expect("create disabled manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");
    assert_eq!(mgr.watched_root_count(), 1);
    assert!(!mgr.is_polling_thread_running());

    // Filesystem changes must NOT trigger when enabled=false.
    let skill_dir = root.join("alpha");
    fs::create_dir_all(&skill_dir).expect("create skill dir");
    fs::write(skill_dir.join("SKILL.md"), "# no poll\n").expect("write SKILL.md");
    thread::sleep(Duration::from_millis(120));
    assert_eq!(count.load(Ordering::SeqCst), 0);

    // Host mutations still invalidate per upstream `index.ts:460-465`.
    mgr.observe_host_mutation(skill_dir.join("SKILL.md"));
    assert_eq!(count.load(Ordering::SeqCst), 1);

    mgr.close();
}

#[cfg(unix)]
#[test]
fn follow_symlinks_false_tracks_link_only_while_true_follows_target() {
    use std::os::unix::fs::symlink;

    let temp = TempDirGuard::new("symlinks");
    let target = temp.path().join("real-skills");
    let link_root = temp.path().join("link-skills");
    fs::create_dir_all(&target).expect("create target dir");
    symlink(&target, &link_root).expect("create symlink root");

    // 1) follow_symlinks = false: target edits do NOT trigger, unlinking the symlink DOES.
    let no_follow_count = Arc::new(AtomicUsize::new(0));
    let cb1 = Arc::clone(&no_follow_count);
    let mgr_no_follow = SkillWatchManager::new(
        SkillWatchConfig {
            follow_symlinks: false,
            ..fast_config()
        },
        move || {
            cb1.fetch_add(1, Ordering::SeqCst);
        },
    )
    .expect("create no-follow manager");
    mgr_no_follow
        .observe_roots(&[SkillWatchRoot::new(&link_root)])
        .expect("observe symlink root");

    fs::write(target.join("from_target.md"), "# target change\n").expect("write inside target");
    thread::sleep(Duration::from_millis(140));
    assert_eq!(
        no_follow_count.load(Ordering::SeqCst),
        0,
        "follow_symlinks=false must not follow changes inside symlink target"
    );

    fs::remove_file(&link_root).expect("remove symlink");
    assert!(
        wait_until(Duration::from_millis(1500), || {
            no_follow_count.load(Ordering::SeqCst) >= 1
        }),
        "removing the symlink itself must still invalidate"
    );
    mgr_no_follow.close();

    // 2) follow_symlinks = true: target edits DO trigger.
    symlink(&target, &link_root).expect("recreate symlink root");
    let follow_count = Arc::new(AtomicUsize::new(0));
    let cb2 = Arc::clone(&follow_count);
    let mgr_follow = SkillWatchManager::new(
        SkillWatchConfig {
            follow_symlinks: true,
            ..fast_config()
        },
        move || {
            cb2.fetch_add(1, Ordering::SeqCst);
        },
    )
    .expect("create follow manager");
    mgr_follow
        .observe_roots(&[SkillWatchRoot::new(&link_root)])
        .expect("observe symlink root");

    fs::write(target.join("followed.md"), "# followed\n").expect("write followed.md");
    assert!(
        wait_until(Duration::from_millis(1500), || {
            follow_count.load(Ordering::SeqCst) >= 1
        }),
        "follow_symlinks=true must detect changes inside symlink target"
    );
    mgr_follow.close();
}

#[test]
fn callback_panic_is_isolated_and_watcher_continues() {
    let temp = TempDirGuard::new("panic-isolation");
    let root = temp.path().join("skills");
    fs::create_dir_all(&root).expect("create root");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    let mgr = SkillWatchManager::new(fast_config(), move || {
        let prev = cb_count.fetch_add(1, Ordering::SeqCst);
        if prev == 0 {
            panic!("simulated observer panic");
        }
    })
    .expect("create manager");

    mgr.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");

    // First change panics inside callback.
    fs::write(root.join("first.md"), "# one\n").expect("write first.md");
    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 1),
        "first callback should fire"
    );

    // Second change must still be delivered (polling thread survived panic).
    fs::write(root.join("second.md"), "# two\n").expect("write second.md");
    assert!(
        wait_until(Duration::from_millis(1500), || count.load(Ordering::SeqCst) >= 2),
        "polling thread must remain alive and deliver subsequent invalidations after callback panic"
    );

    mgr.close();

    // Host mutation panic isolation (public API must not panic caller).
    let panic_count = Arc::new(AtomicUsize::new(0));
    let cb_panic = Arc::clone(&panic_count);
    let mgr2 = SkillWatchManager::new(
        SkillWatchConfig {
            enabled: false,
            ..fast_config()
        },
        move || {
            cb_panic.fetch_add(1, Ordering::SeqCst);
            panic!("host mutation callback panic");
        },
    )
    .expect("create manager2");
    mgr2.observe_roots(&[SkillWatchRoot::new(&root)])
        .expect("observe root");
    mgr2.observe_host_mutation(root.join("panic_test.md"));
    assert_eq!(panic_count.load(Ordering::SeqCst), 1);
    mgr2.close();
}

#[test]
fn drop_defensively_stops_polling_thread_without_late_callbacks() {
    let temp = TempDirGuard::new("drop-teardown");
    let root = temp.path().join("skills");
    fs::create_dir_all(&root).expect("create root");

    let count = Arc::new(AtomicUsize::new(0));
    let cb_count = Arc::clone(&count);
    {
        let mgr = SkillWatchManager::new(fast_config(), move || {
            cb_count.fetch_add(1, Ordering::SeqCst);
        })
        .expect("create manager");
        mgr.observe_roots(&[SkillWatchRoot::new(&root)])
            .expect("observe root");
        assert!(mgr.is_polling_thread_running());
    }

    let after_drop = count.load(Ordering::SeqCst);
    fs::write(root.join("after_drop.md"), "# after drop\n").expect("write after drop");
    thread::sleep(Duration::from_millis(120));
    assert_eq!(count.load(Ordering::SeqCst), after_drop);
}
