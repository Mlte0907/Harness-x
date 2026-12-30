//! End-to-end integration tests for `harness-skill-host::assembly`
//! (`M2-batch46` M2-097): `SkillsService`, `FsObservedEvent`,
//! `mutation_tool_name`, `SkillFilesystemAssembly`, and Cordis plugin lifecycle.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::{Context, Plugin, Service};
use harness_fs::{FileSystem, LocalFileSystem, LocalFileSystemConfig};
use harness_skill::{
    FileSystemSkillConfig, SkillErrorCode, SkillLookupOptions, SkillProvider, SkillRegistry,
    SkillViewOptions,
};
use harness_skill_host::{
    declared_caps, mutation_tool_name, FsObservationKind, FsObservedActor, FsObservedEvent,
    FsObservedPayload, SkillFilesystemAssembly, SkillHostErrorCode, SkillWatchConfig,
    SkillWatchRoot, SkillsService, FS_OBSERVED_EVENT_NAME, MAX_ACTOR_HOST_BYTES,
    MAX_ACTOR_NAME_BYTES, MAX_ASSEMBLY_WATCH_ROOTS, MAX_PATH_BYTES, MAX_PROVIDER_NAME_BYTES,
    SKILLS_SERVICE_NAME, SKILL_FILESYSTEM_INJECT, SKILL_FILESYSTEM_PLUGIN_NAME,
};
use harness_types::ErrorCode;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "harness-skill-asm-{label}-{}-{nanos:x}-{id:x}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn root_with_fs_grant() -> Context {
    let sim = Arc::new(SimHost::new(1_000));
    let gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    Context::root_with_host(sim as Arc<dyn HostCaps>, gate)
}

fn fast_watch_config(enabled: bool) -> SkillWatchConfig {
    SkillWatchConfig {
        enabled,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 8,
        follow_symlinks: true,
    }
}

fn make_local_fs(root: &Path) -> Arc<dyn FileSystem> {
    Arc::new(
        LocalFileSystem::new(LocalFileSystemConfig::new(root))
            .expect("construct LocalFileSystem"),
    )
}

fn write_skill_md(root: &Path, dir_name: &str, name: &str, desc: &str, body: &str) -> PathBuf {
    let skill_dir = root.join(dir_name);
    fs::create_dir_all(&skill_dir).expect("create skill dir");
    let file = skill_dir.join("SKILL.md");
    let content = format!("---\nname: {name}\ndescription: {desc}\n---\n{body}\n");
    fs::write(&file, content).expect("write SKILL.md");
    file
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
fn constants_caps_and_debug_redaction() {
    assert_eq!(SKILLS_SERVICE_NAME, "skills");
    assert_eq!(SKILL_FILESYSTEM_PLUGIN_NAME, "skill-filesystem");
    assert_eq!(SKILL_FILESYSTEM_INJECT, ["skills"]);
    assert_eq!(FS_OBSERVED_EVENT_NAME, "fs/observed");
    assert_eq!(declared_caps(), vec![Cap::Fs]);

    // SkillsService plugin declares empty caps and no inject dependencies.
    let skills = Arc::new(SkillsService::new());
    assert_eq!(skills.name(), "skills");
    assert!(skills.check());
    let skills_plugin = SkillsService::plugin(Arc::clone(&skills));
    assert_eq!(skills_plugin.name(), "skills");
    assert!(skills_plugin.inject().is_empty());
    assert_eq!(skills_plugin.provide(), vec!["skills".to_owned()]);
    assert!(skills_plugin.declared_caps().is_empty());

    let skills_dbg = format!("{skills:?}");
    assert!(skills_dbg.contains("SkillsService"));
    assert!(skills_dbg.contains("revision"));

    // FsObservedPayload Debug never leaks parent directory segments.
    let payload = FsObservedPayload::new(
        "/tmp/super-secret-workspace-dir/private-skill/SKILL.md",
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "edit".to_owned(),
            host: Some("secret-remote-host".to_owned()),
        }),
    )
    .expect("valid payload");
    let payload_dbg = format!("{payload:?}");
    assert!(payload_dbg.contains("SKILL.md"));
    assert!(payload_dbg.contains("Present"));
    assert!(payload_dbg.contains("edit"));
    assert!(!payload_dbg.contains("super-secret-workspace-dir"));
    assert!(!payload_dbg.contains("private-skill"));
    assert!(!payload_dbg.contains("secret-remote-host"));

    // SkillFilesystemAssembly Debug never leaks full paths or skill bodies.
    let dir = TempDirGuard::new("debug-redact");
    let secret_root = dir.path().join("hidden-root-marker");
    fs::create_dir_all(&secret_root).expect("create root");
    write_skill_md(
        &secret_root,
        "alpha",
        "alpha",
        "Alpha skill",
        "SUPER_SECRET_SKILL_BODY_TOKEN",
    );
    let skill_cfg = FileSystemSkillConfig {
        provider_name: "filesystem".to_owned(),
        include_default_roots: false,
        custom_skill_dirs: vec![secret_root.clone()],
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let assembly = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            skill_cfg,
            fast_watch_config(false),
            vec![SkillWatchRoot::new(&secret_root)],
        )
        .expect("construct assembly"),
    );

    let fs_plugin = SkillFilesystemAssembly::plugin(Arc::clone(&assembly));
    assert_eq!(fs_plugin.name(), "skill-filesystem");
    assert_eq!(fs_plugin.declared_caps(), vec![Cap::Fs]);
    let inject = fs_plugin.inject();
    let inject_names: Vec<&str> = inject.names().collect();
    assert_eq!(inject_names, vec!["skills"]);

    // Verify SkillHostErrorCode::Closed wire representation and conversion.
    assert_eq!(SkillHostErrorCode::Closed.as_str(), "CLOSED");
    assert_eq!(
        SkillHostErrorCode::parse("CLOSED"),
        Some(SkillHostErrorCode::Closed)
    );
    assert!(SkillHostErrorCode::ALL.contains(&SkillHostErrorCode::Closed));

    let asm_dbg = format!("{assembly:?}");
    assert!(asm_dbg.contains("filesystem"));
    assert!(asm_dbg.contains("watch_roots_count: 1"));
    assert!(!asm_dbg.contains("hidden-root-marker"));
    assert!(!asm_dbg.contains("SUPER_SECRET_SKILL_BODY_TOKEN"));

    assembly.shutdown();
}

#[test]
fn mutation_tool_name_matches_upstream_semantics() {
    assert_eq!(mutation_tool_name(None), None);

    let empty = FsObservedActor {
        name: String::new(),
        host: None,
    };
    assert_eq!(mutation_tool_name(Some(&empty)), None);

    let read = FsObservedActor {
        name: "read".to_owned(),
        host: None,
    };
    assert_eq!(mutation_tool_name(Some(&read)), None);

    let delete = FsObservedActor {
        name: "delete".to_owned(),
        host: None,
    };
    assert_eq!(mutation_tool_name(Some(&delete)), None);

    let edit_local = FsObservedActor {
        name: "edit".to_owned(),
        host: None,
    };
    assert_eq!(mutation_tool_name(Some(&edit_local)), Some("edit"));

    let write_local = FsObservedActor {
        name: "write".to_owned(),
        host: None,
    };
    assert_eq!(mutation_tool_name(Some(&write_local)), Some("write"));

    // Any `host: Some(_)` (even empty string) is treated as remote -> None.
    let edit_remote = FsObservedActor {
        name: "edit".to_owned(),
        host: Some("remote-exec-1".to_owned()),
    };
    assert_eq!(mutation_tool_name(Some(&edit_remote)), None);

    let write_empty_host = FsObservedActor {
        name: "write".to_owned(),
        host: Some(String::new()),
    };
    assert_eq!(mutation_tool_name(Some(&write_empty_host)), None);
}

#[test]
fn bounded_input_validation_fails_closed_without_panic() {
    // FsObservedPayload bounds.
    let err = FsObservedPayload::new("", FsObservationKind::Absent, None)
        .expect_err("empty display_path");
    assert_eq!(err.code, SkillHostErrorCode::InvalidPath);

    let err = FsObservedPayload::new("a\0b", FsObservationKind::Present, None)
        .expect_err("NUL in display_path");
    assert_eq!(err.code, SkillHostErrorCode::InvalidPath);

    let long_path = "a".repeat(MAX_PATH_BYTES + 1);
    let err = FsObservedPayload::new(long_path, FsObservationKind::Present, None)
        .expect_err("oversized display_path");
    assert_eq!(err.code, SkillHostErrorCode::InvalidPath);

    let err = FsObservedActor::new("x".repeat(MAX_ACTOR_NAME_BYTES + 1), None)
        .expect_err("oversized actor name");
    assert_eq!(err.code, SkillHostErrorCode::LimitExceeded);

    let err = FsObservedActor::new("edit", Some("h".repeat(MAX_ACTOR_HOST_BYTES + 1)))
        .expect_err("oversized actor host");
    assert_eq!(err.code, SkillHostErrorCode::LimitExceeded);

    let err = FsObservedActor::new("ed\0it", None).expect_err("NUL in actor name");
    assert_eq!(err.code, SkillHostErrorCode::InvalidConfig);

    // SkillFilesystemAssembly bounds.
    let dir = TempDirGuard::new("bounds");
    let fs_impl = make_local_fs(dir.path());

    let empty_name_cfg = FileSystemSkillConfig {
        provider_name: String::new(),
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let err = SkillFilesystemAssembly::new(
        Arc::clone(&fs_impl),
        empty_name_cfg,
        fast_watch_config(false),
        vec![],
    )
    .expect_err("empty provider_name");
    assert_eq!(err.code, SkillHostErrorCode::InvalidConfig);

    let long_name_cfg = FileSystemSkillConfig {
        provider_name: "p".repeat(MAX_PROVIDER_NAME_BYTES + 1),
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let err = SkillFilesystemAssembly::new(
        Arc::clone(&fs_impl),
        long_name_cfg,
        fast_watch_config(false),
        vec![],
    )
    .expect_err("oversized provider_name");
    assert_eq!(err.code, SkillHostErrorCode::LimitExceeded);

    let ctrl_name_cfg = FileSystemSkillConfig {
        provider_name: "bad\nname".to_owned(),
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let err = SkillFilesystemAssembly::new(
        Arc::clone(&fs_impl),
        ctrl_name_cfg,
        fast_watch_config(false),
        vec![],
    )
    .expect_err("control char in provider_name");
    assert_eq!(err.code, SkillHostErrorCode::InvalidConfig);

    let too_many_roots: Vec<SkillWatchRoot> = (0..=MAX_ASSEMBLY_WATCH_ROOTS)
        .map(|i| SkillWatchRoot::new(dir.path().join(format!("r-{i}"))))
        .collect();
    let valid_cfg = FileSystemSkillConfig {
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let err = SkillFilesystemAssembly::new(
        Arc::clone(&fs_impl),
        valid_cfg.clone(),
        fast_watch_config(false),
        too_many_roots,
    )
    .expect_err("too many watch_roots");
    assert_eq!(err.code, SkillHostErrorCode::LimitExceeded);

    let err = SkillFilesystemAssembly::new(
        fs_impl,
        valid_cfg,
        fast_watch_config(false),
        vec![SkillWatchRoot::new("")],
    )
    .expect_err("empty watch_root path");
    assert_eq!(err.code, SkillHostErrorCode::InvalidPath);
}

#[test]
fn end_to_end_cordis_skills_and_skill_filesystem_lifecycle() {
    let dir = TempDirGuard::new("e2e");
    let custom_root = dir.path().join("custom-skills");
    fs::create_dir_all(&custom_root).expect("create custom root");
    let skill_path = write_skill_md(
        &custom_root,
        "deploy-helper",
        "deploy-helper",
        "Deploy helper instructions",
        "Run deployment steps safely v1.",
    );

    let root = root_with_fs_grant();

    // Mount `skills` plugin with zero grants (caps = []).
    let registry = Arc::new(SkillRegistry::new());
    let skills_svc = Arc::new(SkillsService::from_registry(Arc::clone(&registry)));
    let skills_fiber = root
        .plugin(SkillsService::plugin(Arc::clone(&skills_svc)))
        .expect("skills plugin mounts without grants");

    // Mount `skill-filesystem` plugin with explicit Cap::Fs grant.
    let skill_cfg = FileSystemSkillConfig {
        provider_name: "filesystem".to_owned(),
        include_default_roots: false,
        custom_skill_dirs: vec![custom_root.clone()],
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let assembly = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            skill_cfg,
            fast_watch_config(true),
            vec![SkillWatchRoot::new(&custom_root)],
        )
        .expect("construct assembly"),
    );

    let fs_fiber = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&assembly)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("skill-filesystem mounts with Cap::Fs grant");

    // Locate service through Cordis and verify discovery + body read.
    let located = root
        .locate::<SkillsService>(SKILLS_SERVICE_NAME)
        .expect("locate skills service");
    assert!(Arc::ptr_eq(located.registry(), &registry));

    let view = SkillViewOptions::default();
    let summaries = located.registry().list(&view).expect("list skills");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].name, "deploy-helper");
    assert_eq!(summaries[0].provider, "filesystem");
    assert_eq!(assembly.watched_root_count(), 1);
    assert!(assembly.is_polling_thread_running());

    let loaded = located
        .registry()
        .get("deploy-helper", &view)
        .expect("get skill")
        .expect("skill present");
    assert!(loaded.content.contains("Run deployment steps safely v1."));

    // fs/observed filtering: read actor, missing actor, remote host edit, unrelated path -> no invalidation.
    let rev_before = registry.revision();

    let read_event = FsObservedPayload::new(
        &skill_path,
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "read".to_owned(),
            host: None,
        }),
    )
    .expect("read payload");
    root.emit::<FsObservedEvent>(&read_event).expect("emit read");
    assert_eq!(registry.revision(), rev_before, "read must not invalidate");

    let no_actor_event =
        FsObservedPayload::new(&skill_path, FsObservationKind::Present, None).expect("no actor");
    root.emit::<FsObservedEvent>(&no_actor_event)
        .expect("emit no actor");
    assert_eq!(
        registry.revision(),
        rev_before,
        "missing actor must not invalidate"
    );

    let remote_edit_event = FsObservedPayload::new(
        &skill_path,
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "edit".to_owned(),
            host: Some("ssh-prod".to_owned()),
        }),
    )
    .expect("remote edit");
    root.emit::<FsObservedEvent>(&remote_edit_event)
        .expect("emit remote edit");
    assert_eq!(
        registry.revision(),
        rev_before,
        "remote host edit must not invalidate"
    );

    let unrelated_edit = FsObservedPayload::new(
        dir.path().join("unrelated.md"),
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "edit".to_owned(),
            host: None,
        }),
    )
    .expect("unrelated edit");
    root.emit::<FsObservedEvent>(&unrelated_edit)
        .expect("emit unrelated edit");
    assert_eq!(
        registry.revision(),
        rev_before,
        "unrelated path edit must not invalidate"
    );

    // Local edit on watched SKILL.md -> triggers invalidate (revision advances).
    let local_edit = FsObservedPayload::new(
        &skill_path,
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "edit".to_owned(),
            host: None,
        }),
    )
    .expect("local edit");
    root.emit::<FsObservedEvent>(&local_edit)
        .expect("emit local edit");
    let rev_after_edit = registry.revision();
    assert!(
        rev_after_edit > rev_before,
        "local edit on skill path must bump registry revision"
    );

    // Local write on top-level `.md` in watched root -> also triggers invalidate.
    let top_md_write = FsObservedPayload::new(
        custom_root.join("quick-tip.md"),
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "write".to_owned(),
            host: None,
        }),
    )
    .expect("local write");
    root.emit::<FsObservedEvent>(&top_md_write)
        .expect("emit local write");
    let rev_after_write = registry.revision();
    assert!(
        rev_after_write > rev_after_edit,
        "local write on root .md must bump registry revision"
    );

    // Background polling watcher detects real on-disk SKILL.md edit and invalidates registry.
    let rev_before_disk = registry.revision();
    write_skill_md(
        &custom_root,
        "deploy-helper",
        "deploy-helper",
        "Deploy helper instructions v2",
        "Run deployment steps safely v2 with extra verification steps.",
    );
    assert!(
        wait_until(Duration::from_secs(2), || {
            registry.revision() > rev_before_disk
        }),
        "background polling watcher must invalidate registry on real SKILL.md disk edit"
    );
    let reloaded = registry
        .get("deploy-helper", &view)
        .expect("reload skill")
        .expect("skill still present");
    assert!(reloaded.content.contains("safely v2"));

    // Capture one candidate before disposal to verify post-dispose `get()` rejection.
    let pre_dispose_obs = assembly
        .list(&SkillLookupOptions::default())
        .expect("list before dispose");
    assert_eq!(pre_dispose_obs.candidates.len(), 1);
    let captured_candidate = pre_dispose_obs.candidates[0].clone();

    // Dispose skill-filesystem fiber -> provider unregistered, watcher stopped, list empty.
    fs_fiber.dispose().expect("dispose skill-filesystem fiber");
    assert!(assembly.is_closed());
    assert!(!assembly.is_polling_thread_running());
    assert_eq!(assembly.watched_root_count(), 0);

    let after_dispose = registry.list(&view).expect("list after dispose");
    assert!(
        after_dispose.is_empty(),
        "provider must be unregistered on fiber disposal"
    );

    // Post-dispose: emitting fs/observed and editing disk must produce zero late invalidations.
    let rev_after_dispose = registry.revision();
    root.emit::<FsObservedEvent>(&local_edit)
        .expect("emit after dispose is harmless");
    write_skill_md(
        &custom_root,
        "deploy-helper",
        "deploy-helper",
        "Deploy helper v3",
        "v3 body after dispose should not trigger late invalidation.",
    );
    thread::sleep(Duration::from_millis(80));
    assert_eq!(
        registry.revision(),
        rev_after_dispose,
        "zero late invalidation callbacks after fiber disposal"
    );

    // Post-dispose direct operations on assembly fail closed with structured errors.
    let list_err = assembly
        .list(&SkillLookupOptions::default())
        .expect_err("list on closed assembly");
    assert_eq!(list_err.skill_code, SkillErrorCode::SkillReadFailed);
    assert!(list_err.found.contains("closed"));

    let get_err = assembly
        .get(&captured_candidate, &SkillLookupOptions::default())
        .expect_err("get on closed assembly");
    assert_eq!(get_err.skill_code, SkillErrorCode::SkillReadFailed);
    assert!(get_err.found.contains("closed"));

    let obs_err = assembly
        .observe_host_mutation(&skill_path)
        .expect_err("observe_host_mutation on closed assembly");
    assert_eq!(obs_err.code, SkillHostErrorCode::Closed);

    let bind_err = assembly
        .bind_registry(&registry)
        .expect_err("bind_registry on closed assembly");
    assert_eq!(bind_err.code, SkillHostErrorCode::Closed);

    // Idempotent shutdown does not panic.
    assembly.shutdown();

    skills_fiber.dispose().expect("dispose skills fiber");
}

#[test]
fn mount_guards_missing_skills_missing_grant_and_duplicate_mounts() {
    let dir = TempDirGuard::new("guards");
    let custom_root = dir.path().join("skills");
    fs::create_dir_all(&custom_root).expect("create root");
    write_skill_md(
        &custom_root,
        "alpha",
        "alpha",
        "Alpha skill",
        "Alpha body.",
    );

    let root = root_with_fs_grant();

    let make_assembly = |provider_name: &str| {
        let cfg = FileSystemSkillConfig {
            provider_name: provider_name.to_owned(),
            include_default_roots: false,
            custom_skill_dirs: vec![custom_root.clone()],
            base_cwd: dir.path().to_path_buf(),
            ..FileSystemSkillConfig::default()
        };
        Arc::new(
            SkillFilesystemAssembly::new(
                make_local_fs(dir.path()),
                cfg,
                fast_watch_config(false),
                vec![SkillWatchRoot::new(&custom_root)],
            )
            .expect("construct assembly"),
        )
    };

    // 1. Mounting skill-filesystem without `skills` service fails (NotFound) and does not close assembly.
    let asm_no_skills = make_assembly("filesystem");
    let err = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&asm_no_skills)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("missing skills service must reject mount");
    assert_eq!(err.code, ErrorCode::NotFound);
    assert!(
        !asm_no_skills.is_closed(),
        "failed mount must not close assembly"
    );

    // 2. Mount `skills` plugin; duplicate `skills` mount fails without affecting first.
    let skills_first = Arc::new(SkillsService::new());
    let skills_fiber = root
        .plugin(SkillsService::plugin(Arc::clone(&skills_first)))
        .expect("first skills mount");
    let skills_second = Arc::new(SkillsService::new());
    let dup_skills = root
        .plugin(SkillsService::plugin(Arc::clone(&skills_second)))
        .expect_err("duplicate skills mount must fail");
    assert_eq!(dup_skills.code, ErrorCode::InvalidInput);
    let located = root
        .locate::<SkillsService>(SKILLS_SERVICE_NAME)
        .expect("first skills service remains intact");
    assert!(Arc::ptr_eq(&located, &skills_first));

    // 3. Mounting skill-filesystem without Cap::Fs grant fails with CapabilityDenied.
    let err = root
        .plugin(SkillFilesystemAssembly::plugin(Arc::clone(&asm_no_skills)))
        .expect_err("missing Cap::Fs grant must reject mount");
    assert_eq!(err.code, ErrorCode::CapabilityDenied);
    assert!(!asm_no_skills.is_closed());

    // 4. Mount first skill-filesystem provider, then attempt duplicate provider_name mount.
    let first_fiber = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&asm_no_skills)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("first skill-filesystem mount succeeds");

    let dup_assembly = make_assembly("filesystem");
    let dup_err = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&dup_assembly)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("duplicate provider name must fail");
    assert_eq!(dup_err.code, ErrorCode::InvalidInput);
    assert!(
        !dup_assembly.is_closed(),
        "failing duplicate assembly must NOT be closed"
    );
    assert!(
        !asm_no_skills.is_closed(),
        "first assembly must remain open and unaffected"
    );

    // First provider still serves skills cleanly.
    let list = skills_first
        .registry()
        .list(&SkillViewOptions::default())
        .expect("list via first provider");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].name, "alpha");

    // 5. Reserved provider name "runtime" fails mount without closing assembly.
    let runtime_asm = make_assembly("runtime");
    let rt_err = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&runtime_asm)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("reserved provider name runtime must fail");
    assert_eq!(rt_err.code, ErrorCode::InvalidInput);
    assert!(!runtime_asm.is_closed());

    // 6. Mounting an already-closed assembly fails with InvalidState.
    let closed_asm = make_assembly("closed-provider");
    closed_asm.shutdown();
    let closed_err = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&closed_asm)),
            [Grant::direct([Cap::Fs])],
        )
        .expect_err("mounting closed assembly must fail");
    assert_eq!(closed_err.code, ErrorCode::InvalidState);

    // Cleanup open assemblies explicitly.
    dup_assembly.shutdown();
    runtime_asm.shutdown();
    first_fiber.dispose().expect("dispose first provider");
    skills_fiber.dispose().expect("dispose skills");
}

#[test]
fn observe_roots_failure_marks_observation_incomplete_without_swallowing_error() {
    let dir = TempDirGuard::new("incomplete");
    let custom_root = dir.path().join("custom");
    fs::create_dir_all(&custom_root).expect("create custom root");
    write_skill_md(
        &custom_root,
        "beta",
        "beta",
        "Beta skill",
        "Beta instructions.",
    );

    // With max_projects = 1, SkillWatchManager's max_total_roots = 1 * 4 + 64 = 68.
    // Injecting 69 distinct shared watch_roots stays within MAX_ASSEMBLY_WATCH_ROOTS (4096)
    // but triggers LimitExceeded inside SkillWatchManager::observe_roots during list().
    let watch_cfg = SkillWatchConfig {
        enabled: false,
        stability_threshold_ms: 20,
        poll_interval_ms: 10,
        max_projects: 1,
        follow_symlinks: true,
    };
    let watch_roots: Vec<SkillWatchRoot> = (0..69)
        .map(|i| SkillWatchRoot::new(dir.path().join(format!("watch-{i}"))))
        .collect();

    let skill_cfg = FileSystemSkillConfig {
        provider_name: "filesystem".to_owned(),
        include_default_roots: false,
        custom_skill_dirs: vec![custom_root.clone()],
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };

    let assembly = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            skill_cfg,
            watch_cfg,
            watch_roots,
        )
        .expect("assembly constructs within MAX_ASSEMBLY_WATCH_ROOTS"),
    );

    let obs = assembly
        .list(&SkillLookupOptions::default())
        .expect("list still returns candidates on observe_roots failure");
    assert!(
        !obs.complete,
        "watcher observe_roots failure must mark observation incomplete (index.ts:240-246)"
    );
    assert_eq!(obs.candidates.len(), 1);
    assert_eq!(obs.candidates[0].summary.name, "beta");

    let warnings = assembly.drain_warnings();
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("observe_roots") && w.contains("LIMIT_EXCEEDED")),
        "observe_roots failure must be recorded as a redacted warning, got: {warnings:?}"
    );
    assert!(
        warnings
            .iter()
            .all(|w| !w.contains(&dir.path().to_string_lossy().to_string())),
        "warning must not leak full filesystem path"
    );

    // Registry snapshot propagates incomplete flag (non-cacheable).
    let registry = SkillRegistry::new();
    registry
        .register_provider(Arc::clone(&assembly) as Arc<dyn SkillProvider>, None)
        .expect("register provider");
    let snap = registry
        .snapshot(&SkillViewOptions::default())
        .expect("snapshot");
    assert!(!snap.complete);
    assert_eq!(snap.skills.len(), 1);

    assembly.shutdown();
}

#[test]
fn fs_observed_listener_contains_errors_without_breaking_emit_chain() {
    let dir = TempDirGuard::new("contain");
    let custom_root = dir.path().join("skills");
    fs::create_dir_all(&custom_root).expect("create custom root");
    let skill_path = write_skill_md(&custom_root, "gamma", "gamma", "Gamma", "Gamma body.");

    let root = root_with_fs_grant();
    let skills = Arc::new(SkillsService::new());
    let skills_fiber = root
        .plugin(SkillsService::plugin(Arc::clone(&skills)))
        .expect("mount skills");

    let skill_cfg = FileSystemSkillConfig {
        provider_name: "filesystem".to_owned(),
        include_default_roots: false,
        custom_skill_dirs: vec![custom_root.clone()],
        base_cwd: dir.path().to_path_buf(),
        ..FileSystemSkillConfig::default()
    };
    let assembly = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            skill_cfg,
            fast_watch_config(false),
            vec![SkillWatchRoot::new(&custom_root)],
        )
        .expect("construct assembly"),
    );

    let fs_fiber = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&assembly)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount skill-filesystem");

    let downstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&downstream_hits);
    let _sub = root
        .on_emit::<FsObservedEvent>(move |_payload| {
            hits_clone.fetch_add(1, Ordering::Relaxed);
            Ok(())
        })
        .expect("register downstream listener");

    // Manually shut down the assembly while the fiber is still mounted so
    // `observe_host_mutation` returns `Err(Closed)`; `fs/observed` must
    // contain the error and still invoke downstream listeners without failing `emit`.
    assembly.shutdown();

    let edit_event = FsObservedPayload::new(
        &skill_path,
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "edit".to_owned(),
            host: None,
        }),
    )
    .expect("edit payload");
    root.emit::<FsObservedEvent>(&edit_event)
        .expect("fs/observed emit must stay non-throwing");
    assert_eq!(downstream_hits.load(Ordering::Relaxed), 1);

    fs_fiber.dispose().expect("dispose fs fiber");
    skills_fiber.dispose().expect("dispose skills fiber");
}

#[test]
fn distinct_providers_coexist_and_disabled_polling_still_invalidates_on_fs_observed() {
    let dir = TempDirGuard::new("multi-provider");
    let root_a = dir.path().join("root-a");
    let root_b = dir.path().join("root-b");
    fs::create_dir_all(&root_a).expect("create root_a");
    fs::create_dir_all(&root_b).expect("create root_b");
    let skill_a_path = write_skill_md(&root_a, "skill-a", "skill-a", "Skill A", "Body A.");
    write_skill_md(&root_b, "skill-b", "skill-b", "Skill B", "Body B.");

    let root = root_with_fs_grant();
    let skills = Arc::new(SkillsService::new());
    let skills_fiber = root
        .plugin(SkillsService::plugin(Arc::clone(&skills)))
        .expect("mount skills");

    let asm_a = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            FileSystemSkillConfig {
                provider_name: "fs-a".to_owned(),
                include_default_roots: false,
                custom_skill_dirs: vec![root_a.clone()],
                base_cwd: dir.path().to_path_buf(),
                ..FileSystemSkillConfig::default()
            },
            fast_watch_config(false),
            vec![SkillWatchRoot::new(&root_a)],
        )
        .expect("construct asm_a"),
    );
    let asm_b = Arc::new(
        SkillFilesystemAssembly::new(
            make_local_fs(dir.path()),
            FileSystemSkillConfig {
                provider_name: "fs-b".to_owned(),
                include_default_roots: false,
                custom_skill_dirs: vec![root_b.clone()],
                base_cwd: dir.path().to_path_buf(),
                ..FileSystemSkillConfig::default()
            },
            fast_watch_config(false),
            vec![SkillWatchRoot::new(&root_b)],
        )
        .expect("construct asm_b"),
    );

    let fiber_a = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&asm_a)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount fs-a");
    let fiber_b = root
        .plugin_with_grants(
            SkillFilesystemAssembly::plugin(Arc::clone(&asm_b)),
            [Grant::direct([Cap::Fs])],
        )
        .expect("mount fs-b");

    let view = SkillViewOptions::default();
    let listed = skills.registry().list(&view).expect("list both");
    let names: Vec<&str> = listed.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, vec!["skill-a", "skill-b"]);
    assert!(
        !asm_a.is_polling_thread_running(),
        "disabled polling must not spawn polling thread"
    );

    // Even with polling disabled, fs/observed `write` invalidates matching retained root.
    let rev0 = skills.registry().revision();
    let write_ev = FsObservedPayload::new(
        &skill_a_path,
        FsObservationKind::Present,
        Some(FsObservedActor {
            name: "write".to_owned(),
            host: None,
        }),
    )
    .expect("write payload");
    root.emit::<FsObservedEvent>(&write_ev).expect("emit write");
    assert!(skills.registry().revision() > rev0);

    // Disposing fiber_a unregisters only fs-a; fs-b remains active.
    fiber_a.dispose().expect("dispose fs-a");
    assert!(asm_a.is_closed());
    assert!(!asm_b.is_closed());
    let remaining = skills.registry().list(&view).expect("list remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].name, "skill-b");

    fiber_b.dispose().expect("dispose fs-b");
    skills_fiber.dispose().expect("dispose skills");

    // Verify consuming close(self) and dispose(self) helpers.
    let standalone_a = SkillFilesystemAssembly::new(
        make_local_fs(dir.path()),
        FileSystemSkillConfig {
            provider_name: "standalone-a".to_owned(),
            include_default_roots: false,
            base_cwd: dir.path().to_path_buf(),
            ..FileSystemSkillConfig::default()
        },
        fast_watch_config(false),
        vec![],
    )
    .expect("standalone_a");
    standalone_a.close();

    let standalone_b = SkillFilesystemAssembly::new(
        make_local_fs(dir.path()),
        FileSystemSkillConfig {
            provider_name: "standalone-b".to_owned(),
            include_default_roots: false,
            base_cwd: dir.path().to_path_buf(),
            ..FileSystemSkillConfig::default()
        },
        fast_watch_config(false),
        vec![],
    )
    .expect("standalone_b");
    standalone_b.dispose();
}
