use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use harness_caps::{Cap, CapabilityGate, Grant, HostCaps, SimHost};
use harness_cordis::Context;
use harness_credentials::{credential_ref, MAX_CREDENTIAL_VALUE_BYTES};
use harness_credentials_local_host::{
    CredentialsFileStore, CredentialsHostErrorCode, CredentialsService, LaunchEnvironmentSnapshot,
    LaunchEnvironmentSource, LocalCredentialSource, SecretValue, CREDENTIALS_FILENAME,
    DSH_LAUNCH_ENVIRONMENT_KEY,
};
use harness_launch_environment::{
    build_layered_launch_environment, create_launch_environment_snapshot, DotenvLayerInput,
    LaunchEnvironmentLayerInput, LaunchEnvironmentLimits, LaunchPlatform,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("harness-cred-dotenv-{label}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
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
fn store_four_tier_precedence_and_empty_value_fallthrough() {
    let tmp = TempDir::new("store-four-tier");
    let doc_path = tmp.path().join(CREDENTIALS_FILENAME);
    let store = CredentialsFileStore::new(&doc_path).unwrap();

    let r_all = credential_ref("KEY_ALL").unwrap();
    let r_no_proc = credential_ref("KEY_NO_PROC").unwrap();
    let r_empty_proc = credential_ref("KEY_EMPTY_PROC").unwrap();
    let r_empty_proj = credential_ref("KEY_EMPTY_PROJ").unwrap();
    let r_all_empty = credential_ref("KEY_ALL_EMPTY").unwrap();
    let r_absent = credential_ref("KEY_ABSENT").unwrap();

    let snapshot = create_launch_environment_snapshot(
        &[
            LaunchEnvironmentLayerInput::process([
                ("KEY_ALL", "secret-from-process"),
                ("KEY_EMPTY_PROC", ""),
                ("KEY_EMPTY_PROJ", ""),
                ("KEY_ALL_EMPTY", ""),
            ]),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::ProjectEnv,
                Some("/work/.env".to_string()),
                [
                    ("KEY_ALL", "secret-from-project"),
                    ("KEY_NO_PROC", "secret-project-only"),
                    ("KEY_EMPTY_PROC", "secret-project-after-empty-proc"),
                    ("KEY_EMPTY_PROJ", ""),
                    ("KEY_ALL_EMPTY", ""),
                ],
            ),
            LaunchEnvironmentLayerInput::new(
                LaunchEnvironmentSource::UserEnv,
                Some("/home/.dsh/.env".to_string()),
                [
                    ("KEY_ALL", "secret-from-user"),
                    ("KEY_NO_PROC", "secret-user-lower"),
                    ("KEY_EMPTY_PROC", "secret-user-lowest"),
                    ("KEY_EMPTY_PROJ", "secret-user-after-empty-proj"),
                    ("KEY_ALL_EMPTY", ""),
                ],
            ),
        ],
        LaunchPlatform::Posix,
    )
    .unwrap();

    // 1. Before file exists: process > project-env > user-env, empty falls through.
    let res_all = store
        .resolve_ref_with_launch_env(&r_all, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(res_all.source, LocalCredentialSource::Env);
    assert_eq!(res_all.value.expose_secret(), "secret-from-process");
    let info_all = store
        .describe_ref_with_launch_env(&r_all, &snapshot)
        .unwrap();
    assert!(info_all.configured);
    assert_eq!(info_all.source.as_deref(), Some("env"));
    assert!(info_all.writable);
    assert_eq!(info_all.masked, None);

    let res_no_proc = store
        .resolve_ref_with_launch_env(&r_no_proc, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(res_no_proc.source, LocalCredentialSource::ProjectEnv);
    assert_eq!(res_no_proc.value.expose_secret(), "secret-project-only");
    let info_no_proc = store
        .describe_ref_with_launch_env(&r_no_proc, &snapshot)
        .unwrap();
    assert!(info_no_proc.configured);
    assert_eq!(info_no_proc.source.as_deref(), Some("project-env"));
    assert!(info_no_proc.writable);
    assert_eq!(info_no_proc.masked, None);

    // Empty process falls through to project-env.
    let res_empty_proc = store
        .resolve_ref_with_launch_env(&r_empty_proc, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(res_empty_proc.source, LocalCredentialSource::ProjectEnv);
    assert_eq!(
        res_empty_proc.value.expose_secret(),
        "secret-project-after-empty-proc"
    );
    assert_eq!(
        store
            .describe_ref_with_launch_env(&r_empty_proc, &snapshot)
            .unwrap()
            .source
            .as_deref(),
        Some("project-env")
    );

    // Empty process + empty project-env falls through to user-env.
    let res_empty_proj = store
        .resolve_ref_with_launch_env(&r_empty_proj, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(res_empty_proj.source, LocalCredentialSource::UserEnv);
    assert_eq!(
        res_empty_proj.value.expose_secret(),
        "secret-user-after-empty-proj"
    );
    let info_empty_proj = store
        .describe_ref_with_launch_env(&r_empty_proj, &snapshot)
        .unwrap();
    assert!(info_empty_proj.configured);
    assert_eq!(info_empty_proj.source.as_deref(), Some("user-env"));
    assert!(info_empty_proj.writable);
    assert_eq!(info_empty_proj.masked, None);

    // All empty or absent -> unconfigured (still writable: true).
    for r in [&r_all_empty, &r_absent] {
        assert_eq!(
            store.resolve_ref_with_launch_env(r, &snapshot).unwrap(),
            None
        );
        let info = store.describe_ref_with_launch_env(r, &snapshot).unwrap();
        assert!(!info.configured);
        assert_eq!(info.source, None);
        assert!(info.writable);
        assert_eq!(info.masked, None);
    }

    // 2. Stored file beats env, project-env, and user-env; unset reveals fallback again.
    store
        .set_ref(
            &r_all,
            SecretValue::new("sk-stored-file-secret-value".to_string()).unwrap(),
        )
        .unwrap();
    store
        .set_ref(
            &r_empty_proj,
            SecretValue::new("sk-stored-over-user-env".to_string()).unwrap(),
        )
        .unwrap();

    let stored_all = store
        .resolve_ref_with_launch_env(&r_all, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(stored_all.source, LocalCredentialSource::File);
    assert_eq!(stored_all.value.expose_secret(), "sk-stored-file-secret-value");
    let info_stored = store
        .describe_ref_with_launch_env(&r_all, &snapshot)
        .unwrap();
    assert!(info_stored.configured);
    assert_eq!(info_stored.source.as_deref(), Some("file"));
    assert!(info_stored.writable);
    assert!(info_stored.masked.is_some());

    let stored_over_user = store
        .resolve_ref_with_launch_env(&r_empty_proj, &snapshot)
        .unwrap()
        .unwrap();
    assert_eq!(stored_over_user.source, LocalCredentialSource::File);

    store.unset_ref(&r_all).unwrap();
    store.unset_ref(&r_empty_proj).unwrap();

    assert_eq!(
        store
            .resolve_ref_with_launch_env(&r_all, &snapshot)
            .unwrap()
            .unwrap()
            .source,
        LocalCredentialSource::Env
    );
    assert_eq!(
        store
            .resolve_ref_with_launch_env(&r_empty_proj, &snapshot)
            .unwrap()
            .unwrap()
            .source,
        LocalCredentialSource::UserEnv
    );

    store.close();
}

#[test]
fn service_explicit_snapshot_and_cordis_launch_environment_integration() {
    let tmp = TempDir::new("service-dotenv");
    let doc_path = tmp.path().join(CREDENTIALS_FILENAME);

    let key_ref = credential_ref("DEEPSEEK_API_KEY").unwrap();
    let user_only_ref = credential_ref("USER_ONLY_KEY").unwrap();

    // Build snapshot end-to-end from `.env` text files.
    let project_spec = DotenvLayerInput {
        path: "/work/.env",
        content: "DEEPSEEK_API_KEY=sk-project-dotenv-secret\n",
        is_home: false,
    };
    let user_spec = DotenvLayerInput {
        path: "/home/.dsh/.env",
        content: "DEEPSEEK_API_KEY=sk-user-dotenv-secret\nUSER_ONLY_KEY=sk-user-only-secret\n",
        is_home: true,
    };
    let snapshot = Arc::new(
        build_layered_launch_environment(
            &BTreeMap::new(),
            Some(&project_spec),
            Some(&user_spec),
            LaunchPlatform::Posix,
            LaunchEnvironmentLimits::default(),
        )
        .unwrap(),
    );

    // A. Explicit snapshot injection via `new_with_launch_environment`.
    let svc = CredentialsService::new_with_launch_environment(
        CredentialsFileStore::new(&doc_path).unwrap(),
        Arc::clone(&snapshot),
    )
    .unwrap();

    let dbg = format!("{svc:?}");
    assert!(dbg.contains("launch_env_injected: true"));
    assert!(!dbg.contains("sk-project-dotenv-secret"));
    assert!(!dbg.contains("sk-user-only-secret"));

    let resolved_proj = svc.resolve_ref(&key_ref).unwrap().unwrap();
    assert_eq!(resolved_proj.source, LocalCredentialSource::ProjectEnv);
    assert_eq!(
        resolved_proj.value.expose_secret(),
        "sk-project-dotenv-secret"
    );
    assert_eq!(
        svc.describe_ref(&key_ref).unwrap().source.as_deref(),
        Some("project-env")
    );

    let resolved_user = svc.resolve_ref(&user_only_ref).unwrap().unwrap();
    assert_eq!(resolved_user.source, LocalCredentialSource::UserEnv);
    assert_eq!(resolved_user.value.expose_secret(), "sk-user-only-secret");
    assert_eq!(
        svc.describe_ref(&user_only_ref).unwrap().source.as_deref(),
        Some("user-env")
    );

    // set_ref beats project-env; unset_ref restores project-env.
    svc.set_ref(
        &key_ref,
        SecretValue::new("sk-managed-file-secret".to_string()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        svc.resolve_ref(&key_ref).unwrap().unwrap().source,
        LocalCredentialSource::File
    );
    assert!(svc.describe_ref(&key_ref).unwrap().masked.is_some());

    svc.unset_ref(&key_ref).unwrap();
    assert_eq!(
        svc.resolve_ref(&key_ref).unwrap().unwrap().source,
        LocalCredentialSource::ProjectEnv
    );
    svc.close();

    // B. Cordis Context slot lookup (`DSH_LAUNCH_ENVIRONMENT_KEY`) when service constructed via `new`.
    let sim = Arc::new(SimHost::new(1_000));
    let root_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs])]);
    let ctx = Context::root_with_host(sim as Arc<dyn HostCaps>, root_gate);
    let _snap_disp = ctx
        .provide_arc(DSH_LAUNCH_ENVIRONMENT_KEY, Arc::clone(&snapshot))
        .unwrap();

    let svc_cordis = Arc::new(
        CredentialsService::new(
            CredentialsFileStore::new(&doc_path).unwrap(),
            BTreeMap::new(),
        )
        .unwrap(),
    );
    let fiber = ctx
        .plugin_with_grants(
            CredentialsService::plugin(Arc::clone(&svc_cordis)),
            [Grant::direct([Cap::Fs])],
        )
        .unwrap();

    assert_eq!(
        svc_cordis.resolve_ref(&key_ref).unwrap().unwrap().source,
        LocalCredentialSource::ProjectEnv
    );
    assert_eq!(
        svc_cordis
            .describe_ref(&user_only_ref)
            .unwrap()
            .source
            .as_deref(),
        Some("user-env")
    );

    // Disposal shuts down service and fails closed.
    fiber.dispose().unwrap();
    assert_eq!(
        svc_cordis.resolve_ref(&key_ref).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
    assert_eq!(
        svc_cordis.describe_ref(&key_ref).unwrap_err().code,
        CredentialsHostErrorCode::ServiceClosed
    );
}

#[test]
fn fallback_without_snapshot_does_not_regress_and_oversized_dotenv_fails_closed() {
    let tmp = TempDir::new("no-regression");
    let doc_path = tmp.path().join(CREDENTIALS_FILENAME);
    let api_ref = credential_ref("API_TOKEN").unwrap();

    // Without snapshot injected and without Cordis launchEnvironment, `env_fallback` works as before.
    let mut env_fb = BTreeMap::new();
    env_fb.insert("API_TOKEN".to_string(), "legacy-env-token".to_string());
    let svc_legacy = CredentialsService::new(
        CredentialsFileStore::new(&doc_path).unwrap(),
        env_fb,
    )
    .unwrap();
    let got = svc_legacy.resolve_ref(&api_ref).unwrap().unwrap();
    assert_eq!(got.source, LocalCredentialSource::Env);
    assert_eq!(got.value.expose_secret(), "legacy-env-token");
    assert_eq!(
        svc_legacy.describe_ref(&api_ref).unwrap().source.as_deref(),
        Some("env")
    );
    svc_legacy.close();

    // Oversized dotenv secret (> MAX_CREDENTIAL_VALUE_BYTES) fails closed without echoing value.
    let huge = "X".repeat(MAX_CREDENTIAL_VALUE_BYTES + 1);
    let snap: LaunchEnvironmentSnapshot = create_launch_environment_snapshot(
        &[LaunchEnvironmentLayerInput::new(
            LaunchEnvironmentSource::ProjectEnv,
            Some("/work/.env".to_string()),
            [("API_TOKEN", huge.as_str())],
        )],
        LaunchPlatform::Posix,
    )
    .unwrap();
    let store = CredentialsFileStore::new(&doc_path).unwrap();
    let res_err = store
        .resolve_ref_with_launch_env(&api_ref, &snap)
        .unwrap_err();
    assert_eq!(res_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!res_err.to_string().contains("XXXXXXXX"));

    let desc_err = store
        .describe_ref_with_launch_env(&api_ref, &snap)
        .unwrap_err();
    assert_eq!(desc_err.code, CredentialsHostErrorCode::LimitExceeded);
    assert!(!desc_err.to_string().contains("XXXXXXXX"));
    store.close();
}
