//! Temporary-directory integration tests for `harness-skill` filesystem discovery,
//! priority resolution, malformed frontmatter fail-closed handling, and `skill` tool execution.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use harness_caps::{Cap, CapabilityGate, Grant};
use harness_core::{MemoryToolSink, ToolExecutionRequest, ToolLogSink, ToolRegistry, ToolsService};
use harness_fs::{LocalFileSystem, LocalFileSystemConfig};
use harness_skill::{
    skill_tool, FileSystemSkillConfig, FileSystemSkillProvider, SkillLookupOptions,
    SkillProvider, SkillRegistration, SkillRegistry, SkillSource, SkillToolContext,
    SkillViewOptions,
};
use harness_types::{ErrorCode, ToolCallId};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "harness-skill-test-{tag}-{}-{seq}-{nanos:x}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn write_file(&self, rel: &str, content: &[u8]) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&full, content).expect("write test file");
        full
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn filesystem_discovery_respects_git_root_precedence_skip_system_and_fail_closed_malformed() {
    let tmp = TempDir::new("discover");

    // Create a git repository with nested subdirectory cwd
    fs::create_dir_all(tmp.path().join("repo/.git")).unwrap();
    fs::create_dir_all(tmp.path().join("repo/src/nested")).unwrap();

    // 1. project-dsh (rank 100) wins over project-agents (200), runtime (250), custom (300),
    //    user-dsh (400), user-agents (500), bundled (600)
    tmp.write_file(
        "repo/.dsh/skills/shared-skill/SKILL.md",
        b"---\nname: shared-skill\ndescription: Winner from project-dsh\n---\nProject DSH instructions\n",
    );
    tmp.write_file(
        "repo/.agents/skills/shared-skill/SKILL.md",
        b"---\nname: shared-skill\ndescription: Loser from project-agents\n---\nProject agents body\n",
    );
    tmp.write_file(
        "repo/.agents/skills/agents-only.md",
        b"---\nname: agents-only\ndescription: Flat markdown skill in project-agents\n---\nFlat body\n",
    );
    // Malformed frontmatter and legacy key files must be ignored fail-closed without breaking siblings
    tmp.write_file(
        "repo/.dsh/skills/bad-yaml/SKILL.md",
        b"---\nname: \"unclosed\ndescription: broken\n---\n",
    );
    tmp.write_file(
        "repo/.dsh/skills/legacy-key/SKILL.md",
        b"---\nname: legacy-key\ndescription: bad\ndisableModelInvocation: true\n---\n",
    );
    // Binary file with NUL bytes emits warning and is ignored
    tmp.write_file("repo/.dsh/skills/binary-skill.md", b"\x00\x01\x02not-text");

    // Custom dir (rank 300)
    tmp.write_file(
        "custom/custom-skill/SKILL.md",
        b"---\nname: custom-skill\ndescription: From custom dir\n---\nCustom body\n",
    );

    // user-dsh (rank 400) with .system skipped
    tmp.write_file(
        "dsh-home/skills/.system/hidden-sys/SKILL.md",
        b"---\nname: hidden-sys\ndescription: Must be skipped\n---\nHidden\n",
    );
    tmp.write_file(
        "dsh-home/skills/user-skill/SKILL.md",
        b"---\nname: user-skill\ndescription: From user-dsh\nuser-invocable: false\n---\nUser body\n",
    );

    // user-agents (rank 500)
    tmp.write_file(
        "agents-home/skills/user-skill/SKILL.md",
        b"---\nname: user-skill\ndescription: Shadowed by user-dsh\n---\nShadowed\n",
    );
    tmp.write_file(
        "agents-home/skills/ua-only/SKILL.md",
        b"---\nname: ua-only\ndescription: From user-agents\n---\nUA body\n",
    );

    // bundled (rank 600)
    tmp.write_file(
        "bundled/bundled-skill/SKILL.md",
        b"---\nname: bundled-skill\ndescription: Bundled default\n---\nBundled body\n",
    );

    let fs_provider = Arc::new(
        LocalFileSystem::new(LocalFileSystemConfig::new(tmp.path().join("repo"))).unwrap(),
    );
    let provider = Arc::new(
        FileSystemSkillProvider::new(
            fs_provider,
            FileSystemSkillConfig {
                provider_name: "filesystem".to_owned(),
                include_default_roots: true,
                dsh_home: Some(tmp.path().join("dsh-home")),
                agents_home: Some(tmp.path().join("agents-home")),
                custom_skill_dirs: vec![tmp.path().join("custom")],
                bundled_skill_dir: Some(tmp.path().join("bundled")),
                base_cwd: tmp.path().join("repo"),
                max_message_bytes: None,
            },
        )
        .unwrap(),
    );

    let registry = Arc::new(SkillRegistry::new());
    registry
        .register_provider(Arc::clone(&provider) as Arc<dyn SkillProvider>, None)
        .unwrap();

    // Register a runtime skill (rank 250) competing with custom-skill (rank 300)
    registry
        .register(
            SkillRegistration {
                path: None,
                name: "custom-skill".to_owned(),
                description: "Runtime outranks custom (250 < 300)".to_owned(),
                when_to_use: None,
                invocation: None,
                source: SkillSource::Runtime,
                provider: None,
                resource_base: None,
                content: "Runtime wins over custom".to_owned(),
                metadata: None,
            },
            None,
        )
        .unwrap();

    let view = SkillViewOptions {
        lookup: SkillLookupOptions {
            cwd: Some(tmp.path().join("repo/src/nested")),
            ..Default::default()
        },
        scope: None,
    };

    let snap = registry.snapshot(&view).unwrap();
    assert!(snap.complete);
    let names: Vec<&str> = snap.skills.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "agents-only",
            "bundled-skill",
            "custom-skill",
            "shared-skill",
            "ua-only",
            "user-skill",
        ]
    );
    assert!(!names.contains(&"hidden-sys"));
    assert!(!names.contains(&"bad-yaml"));
    assert!(!names.contains(&"legacy-key"));

    // Verify exact winning sources
    let shared = registry.get("shared-skill", &view).unwrap().unwrap();
    assert_eq!(shared.summary.source, SkillSource::ProjectDsh);
    assert_eq!(shared.content, "Project DSH instructions");

    let custom = registry.get("custom-skill", &view).unwrap().unwrap();
    assert_eq!(custom.summary.source, SkillSource::Runtime);
    assert_eq!(custom.content, "Runtime wins over custom");

    let user = registry.get("user-skill", &view).unwrap().unwrap();
    assert_eq!(user.summary.source, SkillSource::UserDsh);
    assert!(user.summary.invocation.model_invocable);
    assert!(!user.summary.invocation.user_invocable);

    // Malformed & binary files were recorded as warnings
    let warnings = provider.drain_warnings();
    assert!(warnings.len() >= 3);

    // Wire skill_tool with explicit [Cap::Fs] declared_caps and verify deny-by-default gate
    let tool = skill_tool(
        SkillToolContext::new(Arc::clone(&registry))
            .with_view(view)
            .with_declared_caps([Cap::Fs]),
    );
    let sink = Arc::new(MemoryToolSink::new());
    let svc = ToolsService::new(Arc::clone(&sink) as Arc<dyn ToolLogSink>);
    let _disp = svc.register(tool).unwrap();

    let deny_gate = CapabilityGate::default();
    let denied = svc
        .dispatch(
            &ToolExecutionRequest::new(
                ToolCallId::new("c-deny").unwrap(),
                "skill",
                r#"{"name":"shared-skill"}"#,
            ),
            &deny_gate,
        )
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::CapabilityDenied);

    let fs_gate = CapabilityGate::from_grants("test", [Grant::direct([Cap::Fs])]);
    let ok = svc
        .dispatch(
            &ToolExecutionRequest::new(
                ToolCallId::new("c-ok").unwrap(),
                "skill",
                r#"{"name":"shared-skill"}"#,
            ),
            &fs_gate,
        )
        .unwrap();
    assert!(ok.is_success());
    assert!(ok.content()[0].contains("Project DSH instructions"));
    assert!(ok.content()[0].contains("Base directory for this skill:"));
}

#[test]
fn filesystem_provider_handles_deleted_skill_and_budget_limit_cleanly() {
    let tmp = TempDir::new("edge");
    let skill_path = tmp.write_file(
        "skills/ephemeral/SKILL.md",
        b"---\nname: ephemeral\ndescription: Temporary skill\n---\nBody text\n",
    );
    tmp.write_file(
        "skills/big/SKILL.md",
        format!(
            "---\nname: big\ndescription: Oversized skill\n---\n{}\n",
            "x".repeat(4000)
        )
        .as_bytes(),
    );

    let fs_provider: Arc<dyn harness_fs::FileSystem> = Arc::new(
        LocalFileSystem::new(LocalFileSystemConfig::new(tmp.path())).unwrap(),
    );

    // 1. Disappearing file between list() and get() returns Ok(None) cleanly
    let provider = Arc::new(
        FileSystemSkillProvider::new(
            Arc::clone(&fs_provider),
            FileSystemSkillConfig {
                provider_name: "fs-ephemeral".to_owned(),
                include_default_roots: false,
                custom_skill_dirs: vec![tmp.path().join("skills")],
                base_cwd: tmp.path().to_path_buf(),
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let registry = SkillRegistry::new();
    registry
        .register_provider(provider.clone() as Arc<dyn SkillProvider>, None)
        .unwrap();
    let view = SkillViewOptions::default();
    let listed = registry.list(&view).unwrap();
    assert_eq!(listed.len(), 2);

    fs::remove_file(&skill_path).unwrap();
    assert!(registry.get("ephemeral", &view).unwrap().is_none());

    // 2. Tight max_message_bytes budget fails the root and marks snapshot incomplete
    let tight_provider = Arc::new(
        FileSystemSkillProvider::new(
            fs_provider,
            FileSystemSkillConfig {
                provider_name: "fs-tight".to_owned(),
                include_default_roots: false,
                custom_skill_dirs: vec![tmp.path().join("skills")],
                base_cwd: tmp.path().to_path_buf(),
                max_message_bytes: Some(4200), // max_units = (4200 - 4096) / 2 = 52
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let tight_reg = SkillRegistry::new();
    tight_reg
        .register_provider(tight_provider.clone() as Arc<dyn SkillProvider>, None)
        .unwrap();
    let snap = tight_reg.snapshot(&view).unwrap();
    assert!(!snap.complete);
    assert!(snap.skills.is_empty());
    assert!(!tight_provider.drain_warnings().is_empty());
}
