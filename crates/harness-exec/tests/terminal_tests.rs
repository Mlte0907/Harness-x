//! Integration and contract tests for `harness-exec::terminal` (M2-018) and
//! `harness-exec::terminal_bash` (M2-019).
//!
//! Adapted from:
//! - `upstream/dsh/packages/terminal/terminal/tests/service.spec.ts`
//! - `upstream/dsh/packages/terminal/terminal-bash/tests/{config,sanitize,session-buffer,local}.spec.ts`
//!
//! Uses only local processes and temporary directories (zero network calls). Every real-PTY
//! test runs under an explicit hard timeout guard to prevent CI hangs.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use harness_exec::{
    bash_terminal_env, normalize_terminal_text, unsupported_platform_pty_error, utf8_tail,
    BashTerminalBackend, BoundedTextBuffer, SanitizedChunk, ShellDialect, SubprocessErrorCode,
    TerminalBackend, TerminalBackendSession, TerminalBackendSpawnSpec, TerminalBashConfig,
    TerminalError, TerminalErrorCode, TerminalErrorKind, TerminalOwnerId, TerminalReadRequest,
    TerminalReadResult, TerminalSanitizer, TerminalSendOperation, TerminalSendRead,
    TerminalSendRequest, TerminalSendResult, TerminalSessionControl, TerminalSessionId,
    TerminalSessionService, TerminalSessionStatus, TerminalSignal, TerminalSignalResult,
    TerminalSpawnRequest, TerminalWaitReason, CONTROLLED_PROMPT, DEFAULT_BASH_ARGS,
    DEFAULT_BASH_SHELL, PROMPT_MARKER_PREFIX, TERMINAL_ERROR_CODES,
};
use harness_types::HarnessError;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw = std::env::temp_dir().join(format!(
            "harness-exec-terminal-{tag}-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&raw).unwrap();
        let path = fs::canonicalize(&raw).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Hard timeout guard preventing any real-PTY test from hanging indefinitely.
fn run_with_timeout<F>(name: &str, timeout: Duration, f: F)
where
    F: FnOnce() + Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(())) => {
            let _ = handle.join();
        }
        Ok(Err(payload)) => {
            let _ = handle.join();
            std::panic::resume_unwind(payload);
        }
        Err(_) => {
            panic!("PTY test `{name}` exceeded hard timeout guard of {timeout:?}");
        }
    }
}

// ---------------------------------------------------------------------------
// Stub backend/session for deterministic M2-018 registry contract tests
// ---------------------------------------------------------------------------

struct StubSendOp {
    state: Mutex<Option<Result<TerminalSendResult, TerminalError>>>,
    cv: Condvar,
}

impl StubSendOp {
    fn pending() -> Self {
        Self {
            state: Mutex::new(None),
            cv: Condvar::new(),
        }
    }

    fn settle_ok(&self, viewport: &str) {
        let mut st = self.state.lock().unwrap();
        if st.is_none() {
            *st = Some(Ok(TerminalSendResult {
                viewport: viewport.to_owned(),
                wait_reason: TerminalWaitReason::StdinRead,
                session_status: TerminalSessionStatus::Running,
                truncated: false,
            }));
            self.cv.notify_all();
        }
    }
}

impl TerminalSendOperation for StubSendOp {
    fn wait(&self) -> Result<TerminalSendResult, TerminalError> {
        let mut st = self.state.lock().unwrap();
        while st.is_none() {
            st = self.cv.wait(st).unwrap();
        }
        st.clone().unwrap()
    }

    fn wait_timeout(&self, timeout: Duration) -> Option<Result<TerminalSendResult, TerminalError>> {
        let mut st = self.state.lock().unwrap();
        if st.is_none() {
            let (guard, _) = self.cv.wait_timeout(st, timeout).unwrap();
            st = guard;
        }
        st.clone()
    }

    fn try_result(&self) -> Option<Result<TerminalSendResult, TerminalError>> {
        self.state.lock().unwrap().clone()
    }

    fn read_output(&self) -> TerminalSendRead {
        TerminalSendRead {
            delta: "delta".to_owned(),
            truncated: false,
        }
    }

    fn cancel(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.is_some() {
            return false;
        }
        *st = Some(Ok(TerminalSendResult {
            viewport: "done".to_owned(),
            wait_reason: TerminalWaitReason::StdinRead,
            session_status: TerminalSessionStatus::Running,
            truncated: false,
        }));
        self.cv.notify_all();
        true
    }
}

struct StubSession {
    motd: String,
    pid: Option<u32>,
    control: Option<TerminalSessionControl>,
    closed_reasons: Mutex<Vec<String>>,
    status: Mutex<TerminalSessionStatus>,
    reject_close: AtomicBool,
    close_delay: Mutex<Option<Duration>>,
    last_op: Mutex<Option<Arc<StubSendOp>>>,
}

impl StubSession {
    fn new() -> Self {
        Self {
            motd: "stub ready".to_owned(),
            pid: Some(123),
            control: Some(TerminalSessionControl::Agent),
            closed_reasons: Mutex::new(Vec::new()),
            status: Mutex::new(TerminalSessionStatus::Running),
            reject_close: AtomicBool::new(false),
            close_delay: Mutex::new(None),
            last_op: Mutex::new(None),
        }
    }

    fn closed_reasons(&self) -> Vec<String> {
        self.closed_reasons.lock().unwrap().clone()
    }
}

impl TerminalBackendSession for StubSession {
    fn motd(&self) -> &str {
        &self.motd
    }

    fn pid(&self) -> Option<u32> {
        self.pid
    }

    fn control(&self) -> Option<TerminalSessionControl> {
        self.control
    }

    fn start_send(
        &self,
        _request: TerminalSendRequest,
    ) -> Result<Arc<dyn TerminalSendOperation>, TerminalError> {
        let op = Arc::new(StubSendOp::pending());
        *self.last_op.lock().unwrap() = Some(Arc::clone(&op));
        Ok(op)
    }

    fn read(&self, request: TerminalReadRequest) -> Result<TerminalReadResult, TerminalError> {
        Ok(TerminalReadResult {
            text: format!(
                "{}:{}",
                request.offset.unwrap_or(0),
                request.count.unwrap_or(0)
            ),
            total_lines: 1,
            line_begin: 0,
            line_end: 1,
            truncated: false,
        })
    }

    fn signal(&self, signal: TerminalSignal) -> Result<TerminalSignalResult, TerminalError> {
        Ok(TerminalSignalResult {
            delivered: true,
            target_pgid: if signal == TerminalSignal::SigInt {
                12
            } else {
                13
            },
        })
    }

    fn status(&self) -> TerminalSessionStatus {
        self.status.lock().unwrap().clone()
    }

    fn close_session(&self, reason: &str) -> Result<(), TerminalError> {
        self.closed_reasons.lock().unwrap().push(reason.to_owned());
        if let Some(delay) = *self.close_delay.lock().unwrap() {
            thread::sleep(delay);
        }
        if self.reject_close.load(Ordering::SeqCst) {
            return Err(TerminalError::io_error(
                "close failed",
                "clean backend close",
                "simulated close error",
                "test::StubSession::close_session",
                "retry close",
            ));
        }
        *self.status.lock().unwrap() = TerminalSessionStatus::Exited {
            exit_code: Some(0),
            signal: None,
        };
        if let Some(op) = self.last_op.lock().unwrap().as_ref() {
            op.settle_ok("closed");
        }
        Ok(())
    }
}

struct StubBackend {
    backend_type: String,
    sessions: Mutex<Vec<Arc<StubSession>>>,
    spawn_hook: Option<
        Box<
            dyn Fn(
                    TerminalBackendSpawnSpec,
                ) -> Result<Arc<dyn TerminalBackendSession>, TerminalError>
                + Send
                + Sync,
        >,
    >,
}

impl StubBackend {
    fn new(backend_type: &str) -> Self {
        Self {
            backend_type: backend_type.to_owned(),
            sessions: Mutex::new(Vec::new()),
            spawn_hook: None,
        }
    }

    fn with_hook<F>(backend_type: &str, hook: F) -> Self
    where
        F: Fn(TerminalBackendSpawnSpec) -> Result<Arc<dyn TerminalBackendSession>, TerminalError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            backend_type: backend_type.to_owned(),
            sessions: Mutex::new(Vec::new()),
            spawn_hook: Some(Box::new(hook)),
        }
    }
}

impl TerminalBackend for StubBackend {
    fn backend_type(&self) -> &str {
        &self.backend_type
    }

    fn spawn(
        &self,
        spec: TerminalBackendSpawnSpec,
    ) -> Result<Arc<dyn TerminalBackendSession>, TerminalError> {
        if let Some(hook) = &self.spawn_hook {
            return hook(spec);
        }
        let session = Arc::new(StubSession::new());
        self.sessions.lock().unwrap().push(Arc::clone(&session));
        Ok(session)
    }
}

// ---------------------------------------------------------------------------
// M2-018 tests: seam types, error taxonomy, owner-scoped registry
// ---------------------------------------------------------------------------

#[test]
fn terminal_types_and_error_codes_match_upstream() {
    let all_codes = [
        TerminalErrorCode::CleanupFailed,
        TerminalErrorCode::DuplicateBackend,
        TerminalErrorCode::DuplicateName,
        TerminalErrorCode::ForeignSession,
        TerminalErrorCode::InitRejected,
        TerminalErrorCode::NoBackend,
        TerminalErrorCode::NoSandbox,
        TerminalErrorCode::NoSession,
        TerminalErrorCode::OwnerNotLive,
        TerminalErrorCode::SendActive,
        TerminalErrorCode::ServiceDisposing,
        TerminalErrorCode::SessionClosing,
        TerminalErrorCode::SessionExited,
        TerminalErrorCode::StartupExited,
        TerminalErrorCode::StartupTimeout,
    ];
    assert_eq!(all_codes.len(), TERMINAL_ERROR_CODES.len());
    let mut seen = BTreeSet::new();
    for (code, expected) in all_codes.iter().zip(TERMINAL_ERROR_CODES.iter()) {
        assert_eq!(code.as_str(), *expected);
        assert_eq!(TerminalErrorCode::from_code_str(expected), Some(*code));
        assert!(seen.insert(code.as_str()));
    }

    assert_eq!(TerminalWaitReason::StdinRead.as_str(), "stdin_read");
    assert_eq!(TerminalWaitReason::InferredIdle.as_str(), "inferred_idle");
    assert_eq!(TerminalWaitReason::Timeout.as_str(), "timeout");
    assert_eq!(TerminalWaitReason::SessionExit.as_str(), "session_exit");

    for (sig, name) in [
        (TerminalSignal::SigInt, "SIGINT"),
        (TerminalSignal::SigTerm, "SIGTERM"),
        (TerminalSignal::SigKill, "SIGKILL"),
        (TerminalSignal::SigTstp, "SIGTSTP"),
        (TerminalSignal::SigHup, "SIGHUP"),
    ] {
        assert_eq!(sig.as_str(), name);
        assert_eq!(TerminalSignal::from_name(name), Some(sig));
    }
    assert_eq!(TerminalSignal::from_name("SIGUSR1"), None);

    assert_eq!(TerminalSessionStatus::Running.kind_str(), "running");
    assert!(TerminalSessionStatus::Running.is_running());
    let exited = TerminalSessionStatus::Exited {
        exit_code: Some(0),
        signal: None,
    };
    assert_eq!(exited.kind_str(), "exited");
    assert!(exited.is_exited());

    assert_eq!(TerminalSessionControl::Agent.as_str(), "agent");
    assert_eq!(TerminalSessionControl::User.as_str(), "user");

    assert!(TerminalSessionId::new("").is_err());
    assert!(TerminalOwnerId::new("   ").is_err());

    let cleanup = TerminalError::cleanup_failed("setup failed", "cleanup failed", "test::loc");
    assert_eq!(cleanup.terminal_code(), Some(TerminalErrorCode::CleanupFailed));
    assert_eq!(cleanup.code_str(), "CLEANUP_FAILED");
    assert_eq!(
        cleanup.cleanup_errors,
        Some(("setup failed".to_owned(), "cleanup failed".to_owned()))
    );
    let he: HarnessError = cleanup.into();
    assert!(he.found.contains("CLEANUP_FAILED"));
    assert!(!he.expected.is_empty());
    assert!(!he.location.is_empty());
    assert!(!he.fix_hint.is_empty());
}

#[test]
fn registry_backend_registration_and_exact_contribution_unregistration() {
    let svc = TerminalSessionService::new();

    // Reject empty backend type.
    let err = svc
        .register_backend(Arc::new(StubBackend::new("")))
        .unwrap_err();
    assert_eq!(err.code, TerminalErrorKind::InvalidInput);

    // Register & enforce uniqueness.
    let tok1 = svc
        .register_backend(Arc::new(StubBackend::new("stub")))
        .unwrap();
    let tok_other = svc
        .register_backend(Arc::new(StubBackend::new("second")))
        .unwrap();
    assert_eq!(svc.list_backends(), vec!["stub", "second"]);

    let dup = svc
        .register_backend(Arc::new(StubBackend::new("stub")))
        .unwrap_err();
    assert_eq!(dup.terminal_code(), Some(TerminalErrorCode::DuplicateBackend));

    // Exact contribution removal: unregistering tok1 removes "stub", re-registering "stub"
    // gets a new token, and unregistering tok_other removes only "second".
    assert!(svc.unregister_backend(tok1));
    assert_eq!(svc.list_backends(), vec!["second"]);
    let tok_replacement = svc
        .register_backend(Arc::new(StubBackend::new("stub")))
        .unwrap();
    assert_eq!(svc.list_backends(), vec!["second", "stub"]);
    assert!(svc.unregister_backend(tok_other));
    assert_eq!(svc.list_backends(), vec!["stub"]);
    assert!(svc.unregister_backend(tok_replacement));
    assert!(svc.list_backends().is_empty());

    svc.close().unwrap();
}

#[test]
fn registry_owner_isolation_duplicate_names_active_send_and_kill_lifecycle() {
    let svc = Arc::new(TerminalSessionService::new());
    let backend = Arc::new(StubBackend::new("stub"));
    svc.register_backend(backend.clone()).unwrap();

    let owner = TerminalOwnerId::new("owner-a").unwrap();
    let foreign = TerminalOwnerId::new("owner-b").unwrap();

    // Unregistered owner rejected with OWNER_NOT_LIVE.
    let err = svc
        .spawn(&owner, TerminalSpawnRequest::new("stub"), None)
        .unwrap_err();
    assert_eq!(err.terminal_code(), Some(TerminalErrorCode::OwnerNotLive));

    svc.register_owner(owner.clone()).unwrap();
    svc.register_owner(foreign.clone()).unwrap();

    // Unknown backend -> NO_BACKEND.
    let err = svc
        .spawn(&owner, TerminalSpawnRequest::new("missing"), None)
        .unwrap_err();
    assert_eq!(err.terminal_code(), Some(TerminalErrorCode::NoBackend));

    // Empty name -> InvalidInput.
    let err = svc
        .spawn(&owner, TerminalSpawnRequest::new("stub").with_name(""), None)
        .unwrap_err();
    assert_eq!(err.code, TerminalErrorKind::InvalidInput);

    // Pre-aborted spawn -> Aborted.
    let pre_aborted = Arc::new(AtomicBool::new(true));
    let err = svc
        .spawn(&owner, TerminalSpawnRequest::new("stub"), Some(pre_aborted))
        .unwrap_err();
    assert_eq!(err.code, TerminalErrorKind::Aborted);

    // Spawn owner session.
    let created = svc
        .spawn(
            &owner,
            TerminalSpawnRequest::new("stub")
                .with_name("main")
                .with_cwd("/tmp"),
            None,
        )
        .unwrap();
    assert_eq!(created.session_id.as_str(), "pty-1");
    assert_eq!(created.name.as_deref(), Some("main"));
    assert_eq!(created.backend_type, "stub");
    assert_eq!(created.pid, Some(123));
    assert_eq!(created.motd, "stub ready");
    assert_eq!(created.status, TerminalSessionStatus::Running);
    assert_eq!(created.control, Some(TerminalSessionControl::Agent));
    assert!(svc.has_owner_activity(&owner));
    assert!(!svc.has_owner_activity(&foreign));

    // Owner isolation: foreign owner sees empty list and gets FOREIGN_SESSION on every op.
    assert_eq!(svc.list(&owner).len(), 1);
    assert!(svc.list(&foreign).is_empty());
    assert_eq!(
        svc.read(&foreign, &created.session_id, TerminalReadRequest::default())
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::ForeignSession)
    );
    assert_eq!(
        svc.signal(&foreign, &created.session_id, TerminalSignal::SigInt)
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::ForeignSession)
    );
    assert_eq!(
        svc.start_send(
            &foreign,
            &created.session_id,
            TerminalSendRequest::new("ls", true),
        )
        .err()
        .expect("foreign start_send must fail")
        .terminal_code(),
        Some(TerminalErrorCode::ForeignSession)
    );
    assert_eq!(
        svc.kill(&foreign, &created.session_id, "foreign kill")
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::ForeignSession)
    );

    // Unknown session id -> NO_SESSION.
    let missing_id = TerminalSessionId::new("pty-999").unwrap();
    assert_eq!(
        svc.read(&owner, &missing_id, TerminalReadRequest::default())
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::NoSession)
    );

    // Duplicate name rejected for same owner, allowed for distinct owner.
    assert_eq!(
        svc.spawn(&owner, TerminalSpawnRequest::new("stub").with_name("main"), None)
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::DuplicateName)
    );
    let foreign_created = svc
        .spawn(
            &foreign,
            TerminalSpawnRequest::new("stub").with_name("main"),
            None,
        )
        .unwrap();
    assert_eq!(foreign_created.session_id.as_str(), "pty-2");

    // Active send fence: second send rejected with SEND_ACTIVE until first settles.
    let op = svc
        .start_send(
            &owner,
            &created.session_id,
            TerminalSendRequest::new("echo hi", true),
        )
        .unwrap();
    assert_eq!(
        svc.start_send(
            &owner,
            &created.session_id,
            TerminalSendRequest::new("pwd", true),
        )
        .err()
        .expect("concurrent start_send must fail")
        .terminal_code(),
        Some(TerminalErrorCode::SendActive)
    );
    assert_eq!(
        op.read_output(),
        TerminalSendRead {
            delta: "delta".to_owned(),
            truncated: false
        }
    );
    assert!(op.cancel());
    assert!(!op.cancel());
    let settled = op.wait().unwrap();
    assert_eq!(settled.viewport, "done");

    // Next send succeeds immediately after settlement.
    let op2 = svc
        .start_send(
            &owner,
            &created.session_id,
            TerminalSendRequest::new("pwd", true),
        )
        .unwrap();
    assert!(op2.cancel());
    let _ = op2.wait().unwrap();

    // Read & signal work for owner.
    let read_res = svc
        .read(
            &owner,
            &created.session_id,
            TerminalReadRequest {
                offset: Some(2),
                count: Some(5),
            },
        )
        .unwrap();
    assert_eq!(read_res.text, "2:5");
    let sig_res = svc
        .signal(&owner, &created.session_id, TerminalSignal::SigInt)
        .unwrap();
    assert_eq!(
        sig_res,
        TerminalSignalResult {
            delivered: true,
            target_pgid: 12
        }
    );

    // Concurrent kill: leader returns true, concurrent follower returns false.
    {
        let sessions = backend.sessions.lock().unwrap();
        *sessions[0].close_delay.lock().unwrap() = Some(Duration::from_millis(60));
    }
    let bar = Arc::new(Barrier::new(2));
    let svc1 = Arc::clone(&svc);
    let o1 = owner.clone();
    let id1 = created.session_id.clone();
    let b1 = Arc::clone(&bar);
    let t1 = thread::spawn(move || {
        b1.wait();
        svc1.kill(&o1, &id1, "concurrent kill 1").unwrap()
    });
    let svc2 = Arc::clone(&svc);
    let o2 = owner.clone();
    let id2 = created.session_id.clone();
    let b2 = Arc::clone(&bar);
    let t2 = thread::spawn(move || {
        b2.wait();
        svc2.kill(&o2, &id2, "concurrent kill 2").unwrap()
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_ne!(r1, r2, "exactly one concurrent kill must be leader");
    assert!(svc.list(&owner).is_empty());

    // Service close(self) closes remaining foreign session cleanly.
    let owned_svc = Arc::try_unwrap(svc).ok().expect("unique service owner");
    owned_svc.close().unwrap();
    let sessions = backend.sessions.lock().unwrap();
    assert_eq!(sessions[1].closed_reasons(), vec!["PTY service disposed"]);
}

#[test]
fn registry_owner_disposal_rolls_back_pending_spawn_and_retains_cleanup_failure() {
    let svc = Arc::new(TerminalSessionService::new());
    let owner = TerminalOwnerId::new("owner-roll").unwrap();
    svc.register_owner(owner.clone()).unwrap();

    // 1. Slow backend whose owner is disposed mid-spawn -> rolled back with OWNER_NOT_LIVE.
    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let created_session = Arc::new(StubSession::new());
    let sess_for_hook = Arc::clone(&created_session);
    svc.register_backend(Arc::new(StubBackend::with_hook("slow", move |_spec| {
        let _ = started_tx.send(());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Ok(sess_for_hook.clone())
    })))
    .unwrap();

    let svc_spawn = Arc::clone(&svc);
    let owner_spawn = owner.clone();
    let spawn_thread = thread::spawn(move || {
        svc_spawn.spawn(
            &owner_spawn,
            TerminalSpawnRequest::new("slow").with_name("main"),
            None,
        )
    });

    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("backend spawn started");

    // Duplicate name reservation blocks concurrent same-name spawn while pending.
    assert_eq!(
        svc.spawn(&owner, TerminalSpawnRequest::new("slow").with_name("main"), None)
            .unwrap_err()
            .terminal_code(),
        Some(TerminalErrorCode::DuplicateName)
    );

    let svc_dispose = Arc::clone(&svc);
    let owner_dispose = owner.clone();
    let dispose_thread = thread::spawn(move || svc_dispose.dispose_owner(&owner_dispose));
    thread::sleep(Duration::from_millis(30));
    let _ = release_tx.send(());

    let spawn_err = spawn_thread.join().unwrap().unwrap_err();
    assert_eq!(spawn_err.terminal_code(), Some(TerminalErrorCode::OwnerNotLive));
    dispose_thread.join().unwrap().unwrap();
    assert_eq!(created_session.closed_reasons(), vec!["PTY spawn rolled back"]);

    // 2. Backend returning CLEANUP_FAILED retains has_owner_activity until disposal reports it.
    let owner2 = TerminalOwnerId::new("owner-cleanup-fail").unwrap();
    svc.register_owner(owner2.clone()).unwrap();
    svc.register_backend(Arc::new(StubBackend::with_hook(
        "cleanup-fail",
        |_spec| {
            Err(TerminalError::cleanup_failed(
                "startup failed",
                "backend cleanup failed",
                "test::cleanup-fail",
            ))
        },
    )))
    .unwrap();

    let err = svc
        .spawn(&owner2, TerminalSpawnRequest::new("cleanup-fail"), None)
        .unwrap_err();
    assert_eq!(err.terminal_code(), Some(TerminalErrorCode::CleanupFailed));
    assert!(svc.has_owner_activity(&owner2));

    let dispose_err = svc.dispose_owner(&owner2).unwrap_err();
    assert_eq!(
        dispose_err.terminal_code(),
        Some(TerminalErrorCode::CleanupFailed)
    );
    assert!(!svc.has_owner_activity(&owner2));

    let owned_svc = Arc::try_unwrap(svc).ok().expect("unique service owner");
    owned_svc.close().unwrap();
}

// ---------------------------------------------------------------------------
// M2-019 tests: config, sanitizer, bounded buffer, env scrub, real Unix PTY
// ---------------------------------------------------------------------------

#[test]
fn terminal_bash_config_resolution_and_validation() {
    let default_resolved = TerminalBashConfig::default().resolve_and_validate().unwrap();
    assert_eq!(default_resolved.backend_type, "shell");
    assert_eq!(default_resolved.shell_dialect, ShellDialect::Bash);
    assert_eq!(default_resolved.shell_path, DEFAULT_BASH_SHELL);
    assert_eq!(
        default_resolved.shell_args,
        DEFAULT_BASH_ARGS.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()
    );

    // Empty explicit shell_path/shell_args fall back to dialect defaults (config.spec.ts:74-81).
    let mut empty_spec = TerminalBashConfig::default();
    empty_spec.shell_path = Some(String::new());
    empty_spec.shell_args = Some(Vec::new());
    let resolved = empty_spec.resolve_and_validate().unwrap();
    assert_eq!(resolved.shell_path, DEFAULT_BASH_SHELL);
    assert_eq!(resolved.shell_args.len(), 3);

    // Validation rejections.
    let mut bad = TerminalBashConfig::default();
    bad.backend_type = String::new();
    assert_eq!(
        bad.resolve_and_validate().unwrap_err().code,
        TerminalErrorKind::InvalidInput
    );

    let mut bad_rows = TerminalBashConfig::default();
    bad_rows.rows = 0;
    assert_eq!(
        bad_rows.resolve_and_validate().unwrap_err().code,
        TerminalErrorKind::InvalidInput
    );

    let mut bad_read_cap = TerminalBashConfig::default();
    bad_read_cap.scrollback_max_bytes = 1024;
    bad_read_cap.max_read_bytes = 2048;
    assert_eq!(
        bad_read_cap.resolve_and_validate().unwrap_err().code,
        TerminalErrorKind::InvalidInput
    );

    let mut bad_handoff = TerminalBashConfig::default();
    bad_handoff.poll_interval_ms = 10;
    bad_handoff.handoff_grace_ms = 9;
    assert_eq!(
        bad_handoff.resolve_and_validate().unwrap_err().code,
        TerminalErrorKind::InvalidInput
    );

    let mut bad_tail = TerminalBashConfig::default();
    bad_tail.poll_interval_ms = 10;
    bad_tail.prompt_tail_grace_ms = 5;
    assert_eq!(
        bad_tail.resolve_and_validate().unwrap_err().code,
        TerminalErrorKind::InvalidInput
    );

    bad_tail.prompt_tail_grace_ms = 10;
    assert!(bad_tail.resolve_and_validate().is_ok());
}

#[test]
fn terminal_sanitizer_matches_upstream_cases() {
    assert_eq!(PROMPT_MARKER_PREFIX, "133;D;");
    assert_eq!(CONTROLLED_PROMPT, "dsh> ");

    // Split CSI and owned OSC prompt markers.
    let mut san = TerminalSanitizer::new(64);
    assert_eq!(
        san.push("red\x1b[3"),
        SanitizedChunk {
            text: "red".to_owned(),
            prompt: false,
            prompt_tail: None
        }
    );
    assert_eq!(
        san.push("1m text\x1b[0m\r\n"),
        SanitizedChunk {
            text: " text\n".to_owned(),
            prompt: false,
            prompt_tail: None
        }
    );
    assert_eq!(
        san.push("\x1b]133;"),
        SanitizedChunk {
            text: String::new(),
            prompt: false,
            prompt_tail: None
        }
    );
    assert_eq!(
        san.push("D;0\x07dsh> "),
        SanitizedChunk {
            text: "dsh> ".to_owned(),
            prompt: true,
            prompt_tail: Some("dsh> ".to_owned())
        }
    );

    // Unrelated OSC, short escapes, BEL, and incomplete trailing escape.
    let mut san2 = TerminalSanitizer::new(64);
    assert_eq!(san2.push("a\x1b]0;title\x1b\\b\x1b7c\x07").text, "abc");
    assert_eq!(san2.push("tail\x1b").text, "tail");
    assert_eq!(san2.flush(), "");
    assert_eq!(san2.flush(), "");
    assert_eq!(san2.push("\x1b]0;one\x07middle\x1b\\").text, "middle");
    assert_eq!(san2.push("\x1b]0;one\x1b\\middle\x07").text, "middle");
    assert_eq!(san2.push("\x1b]0;title\x1b\\").text, "");

    // CRLF, standalone CR, and trailing CR carry.
    assert_eq!(normalize_terminal_text("a\r\nb\rc\x07"), "a\nb\nc");
    let mut san3 = TerminalSanitizer::new(64);
    assert_eq!(san3.push("a\r").text, "a");
    assert_eq!(san3.push("\nb").text, "\nb");
    assert_eq!(san3.push("\r").text, "");
    assert_eq!(san3.flush(), "\n");

    // Prompt text arriving in a later chunk.
    let mut san4 = TerminalSanitizer::new(64);
    assert_eq!(
        san4.push("\x1b]133;D;0\x07"),
        SanitizedChunk {
            text: String::new(),
            prompt: true,
            prompt_tail: Some(String::new())
        }
    );
    assert_eq!(
        san4.push("dsh> "),
        SanitizedChunk {
            text: "dsh> ".to_owned(),
            prompt: false,
            prompt_tail: Some("dsh> ".to_owned())
        }
    );

    // Oversized unterminated OSC / CSI discard through terminators.
    let mut osc_bel = TerminalSanitizer::new(8);
    assert_eq!(osc_bel.push(&format!("\x1b]0;{}", "x".repeat(16))).text, "");
    assert_eq!(osc_bel.push("more\x07tail").text, "tail");

    let mut osc_st = TerminalSanitizer::new(8);
    osc_st.push(&format!("\x1b]0;{}", "x".repeat(16)));
    assert_eq!(osc_st.push("more\x1b").text, "");
    assert_eq!(osc_st.push("\\tail").text, "tail");

    let mut osc_false_st = TerminalSanitizer::new(8);
    osc_false_st.push(&format!("\x1b]0;{}", "x".repeat(16)));
    osc_false_st.push("\x1b");
    assert_eq!(osc_false_st.push("more").text, "");
    assert_eq!(osc_false_st.push("\x07tail").text, "tail");

    let mut csi = TerminalSanitizer::new(8);
    assert_eq!(csi.push(&format!("\x1b[{}", "1".repeat(16))).text, "");
    assert_eq!(csi.push("123").text, "");
    assert_eq!(csi.push("mtext").text, "text");
}

#[test]
fn bounded_text_buffer_eviction_and_utf8_boundaries() {
    let mut buf = BoundedTextBuffer::new(11, None);
    buf.append("abc界😀éz");
    let (snap, trunc) = buf.snapshot();
    assert_eq!(snap, "c界😀éz");
    assert!(trunc);

    let consumed = buf.consume();
    assert_eq!(consumed.delta, "c界😀éz");
    assert!(consumed.truncated);
    assert_eq!(
        buf.consume(),
        TerminalSendRead {
            delta: String::new(),
            truncated: false
        }
    );

    let (tail, cut) = utf8_tail("abc界😀éz", 11);
    assert_eq!(tail, "c界😀éz");
    assert!(cut);
}

#[test]
fn terminal_bash_env_scrub_and_unsupported_platform_error() {
    let spec = TerminalBackendSpawnSpec {
        session_id: TerminalSessionId::new("pty-7").unwrap(),
        owner: TerminalOwnerId::new("agent-alpha").unwrap(),
        backend_type: "shell".to_owned(),
        name: Some("main".to_owned()),
        cwd: None,
        abort: None,
    };
    let env = bash_terminal_env(&spec, ShellDialect::Bash);
    assert_eq!(env.get("TERM").map(String::as_str), Some("dumb"));
    assert_eq!(env.get("PAGER").map(String::as_str), Some("cat"));
    assert_eq!(env.get("GIT_PAGER").map(String::as_str), Some("cat"));
    assert_eq!(env.get("DSH_SHELL").map(String::as_str), Some("1"));
    assert_eq!(
        env.get("DSH_SESSION_ID").map(String::as_str),
        Some("agent-alpha")
    );
    assert_eq!(
        env.get("DSH_PTY_SESSION_ID").map(String::as_str),
        Some("pty-7")
    );
    assert_eq!(env.get("PS1").map(String::as_str), Some(CONTROLLED_PROMPT));
    assert!(env
        .get("PROMPT_COMMAND")
        .is_some_and(|v| v.contains("133;D;")));
    // Verify no ambient credential-shaped keys survive scrubbing.
    for key in env.keys() {
        let upper = key.to_ascii_uppercase();
        assert!(
            !upper.contains("KEY")
                && !upper.contains("PASSWORD")
                && !upper.contains("SECRET")
                && !upper.contains("TOKEN"),
            "sensitive env key leaked into PTY child env: {key}"
        );
    }

    // Non-Unix structured unsupported error contract.
    let unsup = unsupported_platform_pty_error("windows");
    assert_eq!(
        unsup.code,
        TerminalErrorKind::Subprocess(SubprocessErrorCode::PtyUnavailable)
    );
    assert_eq!(unsup.code_str(), "SUBPROCESS_PTY_UNAVAILABLE");
    assert!(!unsup.expected.is_empty());
    assert!(!unsup.found.is_empty());
    assert!(!unsup.location.is_empty());
    assert!(!unsup.fix_hint.is_empty());

    // Pwsh dialect returns structured SUBPROCESS_PTY_UNAVAILABLE.
    let mut pwsh_cfg = TerminalBashConfig::default();
    pwsh_cfg.shell_dialect = ShellDialect::Pwsh;
    let pwsh_backend = BashTerminalBackend::new(pwsh_cfg, None).unwrap();
    let pwsh_err = pwsh_backend
        .spawn(spec)
        .err()
        .expect("pwsh dialect must be unavailable");
    assert_eq!(
        pwsh_err.code,
        TerminalErrorKind::Subprocess(SubprocessErrorCode::PtyUnavailable)
    );
}

#[cfg(unix)]
#[test]
fn unix_pty_bash_spawn_send_state_persistence_ps1_heal_scrollback_and_close() {
    run_with_timeout(
        "unix_pty_bash_spawn_send_state_persistence_ps1_heal_scrollback_and_close",
        Duration::from_secs(15),
        || {
            let dir = TempDirGuard::new("bash-basic");
            let svc = TerminalSessionService::new();
            let mut cfg = TerminalBashConfig::default();
            cfg.poll_interval_ms = 20;
            cfg.exact_probe_after_ms = 50;
            cfg.idle_silence_ms = 1_500;
            cfg.handoff_grace_ms = 250;
            cfg.timeout_ms = 5_000;
            cfg.dispose_grace_ms = 500;
            cfg.scrollback_lines = 200;
            cfg.scrollback_max_bytes = 32_768;
            cfg.max_read_bytes = 16_384;

            let backend = Arc::new(BashTerminalBackend::new(cfg, Some(dir.path.clone())).unwrap());
            svc.register_backend(backend).unwrap();

            let owner = TerminalOwnerId::new("owner-pty-1").unwrap();
            let other = TerminalOwnerId::new("owner-pty-2").unwrap();
            svc.register_owner(owner.clone()).unwrap();
            svc.register_owner(other.clone()).unwrap();

            let created = svc
                .spawn(
                    &owner,
                    TerminalSpawnRequest::new("shell")
                        .with_name("main")
                        .with_cwd(&dir.path),
                    None,
                )
                .unwrap();
            assert!(created.pid.is_some());
            assert_eq!(created.status, TerminalSessionStatus::Running);
            assert!(
                created.motd.contains(CONTROLLED_PROMPT),
                "expected motd to contain controlled prompt, got: {:?}",
                created.motd
            );
            assert!(svc.list(&other).is_empty());

            // 1. State persists across sends (cwd + exported env var).
            let op1 = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("export KEEP=ok; cd /", true),
                )
                .unwrap();
            let r1 = op1
                .wait_timeout(Duration::from_secs(5))
                .expect("send 1 settled")
                .unwrap();
            assert_eq!(r1.wait_reason, TerminalWaitReason::StdinRead);

            let op2 = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new(
                        r#"printf "cwd=%s keep=%s dsh=%s\n" "$PWD" "$KEEP" "$DSH_SHELL""#,
                        true,
                    ),
                )
                .unwrap();
            let r2 = op2
                .wait_timeout(Duration::from_secs(5))
                .expect("send 2 settled")
                .unwrap();
            assert_eq!(r2.wait_reason, TerminalWaitReason::StdinRead);
            assert!(
                r2.viewport.contains("cwd=/ keep=ok dsh=1"),
                "unexpected viewport: {:?}",
                r2.viewport
            );

            // 2. PS1 override is healed by PROMPT_COMMAND before the next prompt.
            let op3 = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("PS1=broken-prompt", true),
                )
                .unwrap();
            let r3 = op3
                .wait_timeout(Duration::from_secs(5))
                .expect("PS1 override settled")
                .unwrap();
            assert_eq!(r3.wait_reason, TerminalWaitReason::StdinRead);

            let op4 = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new(r#"printf "healed=[%s]\n" "$PS1""#, true),
                )
                .unwrap();
            let r4 = op4
                .wait_timeout(Duration::from_secs(5))
                .expect("PS1 verify settled")
                .unwrap();
            assert_eq!(r4.wait_reason, TerminalWaitReason::StdinRead);
            assert!(
                r4.viewport.contains("healed=[dsh> ]"),
                "PS1 was not healed: {:?}",
                r4.viewport
            );

            // 3. Scrollback retains previous output and paginates.
            let page = svc
                .read(
                    &owner,
                    &created.session_id,
                    TerminalReadRequest {
                        offset: Some(0),
                        count: Some(50),
                    },
                )
                .unwrap();
            assert!(page.text.contains("cwd=/ keep=ok dsh=1"));
            assert!(page.text.contains("healed=[dsh> ]"));
            assert!(page.total_lines >= 2);
            assert_eq!(page.line_begin, 0);
            assert!(page.line_end > 0);

            assert!(svc.kill(&owner, &created.session_id, "test done").unwrap());
            assert!(svc.list(&owner).is_empty());
            svc.close().unwrap();
        },
    );
}

#[cfg(unix)]
#[test]
fn unix_pty_bash_signal_interrupts_foreground_and_close_kills_term_ignoring_child() {
    run_with_timeout(
        "unix_pty_bash_signal_interrupts_foreground_and_close_kills_term_ignoring_child",
        Duration::from_secs(15),
        || {
            let dir = TempDirGuard::new("bash-signal");
            let svc = TerminalSessionService::new();
            let mut cfg = TerminalBashConfig::default();
            cfg.poll_interval_ms = 20;
            cfg.exact_probe_after_ms = 50;
            cfg.idle_silence_ms = 1_500;
            cfg.handoff_grace_ms = 250;
            cfg.timeout_ms = 5_000;
            cfg.dispose_grace_ms = 250;

            let backend = Arc::new(BashTerminalBackend::new(cfg, Some(dir.path.clone())).unwrap());
            svc.register_backend(backend).unwrap();

            let owner = TerminalOwnerId::new("owner-sig").unwrap();
            svc.register_owner(owner.clone()).unwrap();

            let created = svc
                .spawn(
                    &owner,
                    TerminalSpawnRequest::new("shell").with_cwd(&dir.path),
                    None,
                )
                .unwrap();

            // 1. Interrupt a running foreground `sleep 60` via SIGINT.
            let fg_op = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("sleep 60", true),
                )
                .unwrap();
            thread::sleep(Duration::from_millis(120));
            let sig_res = svc
                .signal(&owner, &created.session_id, TerminalSignal::SigInt)
                .unwrap();
            assert!(sig_res.delivered);
            assert!(sig_res.target_pgid > 1);
            let fg_settled = fg_op
                .wait_timeout(Duration::from_secs(5))
                .expect("interrupted foreground send must settle")
                .unwrap();
            assert!(
                matches!(
                    fg_settled.wait_reason,
                    TerminalWaitReason::StdinRead | TerminalWaitReason::InferredIdle
                ),
                "unexpected wait_reason after SIGINT: {:?}",
                fg_settled.wait_reason
            );

            // Verify shell is still responsive after SIGINT.
            let check_op = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("echo AFTER_INT_OK", true),
                )
                .unwrap();
            let check_res = check_op
                .wait_timeout(Duration::from_secs(5))
                .expect("post-SIGINT send must settle")
                .unwrap();
            assert!(check_res.viewport.contains("AFTER_INT_OK"));

            // 2. Spawn a SIGTERM-ignoring background child and verify kill/close escalates to
            //    SIGKILL and leaves no live child process.
            let bg_op = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new(
                        r#"sh -c 'trap "" TERM; sleep 60' & echo CHILD_PID=$!"#,
                        true,
                    ),
                )
                .unwrap();
            let bg_res = bg_op
                .wait_timeout(Duration::from_secs(5))
                .expect("background spawn send settled")
                .unwrap();
            let child_pid: i32 = bg_res
                .viewport
                .lines()
                .find_map(|line| line.trim().strip_prefix("CHILD_PID="))
                .and_then(|num| num.trim().parse().ok())
                .unwrap_or_else(|| panic!("missing CHILD_PID in viewport: {:?}", bg_res.viewport));
            assert!(child_pid > 1);

            svc.kill(&owner, &created.session_id, "teardown test")
                .unwrap();
            svc.close().unwrap();

            // Verify the TERM-ignoring child is no longer alive (excluding zombies on Linux).
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while process_is_live_unix(child_pid) && std::time::Instant::now() < deadline {
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !process_is_live_unix(child_pid),
                "SIGTERM-ignoring child {child_pid} must be dead after PTY kill"
            );
        },
    );
}

#[cfg(unix)]
fn process_is_live_unix(pid: i32) -> bool {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: signal 0 performs existence check only.
    let rc = unsafe { kill(pid, 0) };
    if rc != 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(rparen) = stat.rfind(')') {
                if let Some(state) = stat[rparen + 1..].split_ascii_whitespace().next() {
                    return !matches!(state, "Z" | "X");
                }
            }
        }
    }
    true
}

#[cfg(unix)]
#[test]
fn unix_pty_bash_scrollback_truncation_and_exit_status() {
    run_with_timeout(
        "unix_pty_bash_scrollback_truncation_and_exit_status",
        Duration::from_secs(15),
        || {
            let dir = TempDirGuard::new("bash-trunc-exit");
            let svc = TerminalSessionService::new();
            let mut cfg = TerminalBashConfig::default();
            cfg.poll_interval_ms = 20;
            cfg.exact_probe_after_ms = 50;
            cfg.idle_silence_ms = 1_500;
            cfg.handoff_grace_ms = 250;
            cfg.timeout_ms = 5_000;
            cfg.dispose_grace_ms = 500;
            cfg.scrollback_lines = 10;
            cfg.scrollback_max_bytes = 512;
            cfg.max_read_bytes = 256;

            let backend = Arc::new(BashTerminalBackend::new(cfg, Some(dir.path.clone())).unwrap());
            svc.register_backend(backend).unwrap();

            let owner = TerminalOwnerId::new("owner-trunc").unwrap();
            svc.register_owner(owner.clone()).unwrap();

            let created = svc
                .spawn(
                    &owner,
                    TerminalSpawnRequest::new("shell").with_cwd(&dir.path),
                    None,
                )
                .unwrap();

            // Emit 30 lines to exceed scrollback_lines=10 and scrollback_max_bytes=512.
            let op = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new(
                        "for i in $(seq 1 30); do echo LINE_ITEM_$i; done",
                        true,
                    ),
                )
                .unwrap();
            let res = op
                .wait_timeout(Duration::from_secs(5))
                .expect("loop send settled")
                .unwrap();
            assert!(res.truncated, "expected truncated=true after overflow");

            let scroll = svc
                .read(&owner, &created.session_id, TerminalReadRequest::default())
                .unwrap();
            assert!(scroll.truncated);
            assert!(scroll.total_lines <= 10);
            assert!(scroll.text.len() <= 256);
            assert!(scroll.text.contains("LINE_ITEM_30"));

            // Exit the shell with a known exit code and verify session_exit + Exited(7).
            let exit_op = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("exit 7", true),
                )
                .unwrap();
            let exit_res = exit_op
                .wait_timeout(Duration::from_secs(5))
                .expect("exit send settled")
                .unwrap();
            assert_eq!(exit_res.wait_reason, TerminalWaitReason::SessionExit);
            assert_eq!(
                exit_res.session_status,
                TerminalSessionStatus::Exited {
                    exit_code: Some(7),
                    signal: None
                }
            );

            // Sending to an exited session returns SESSION_EXITED.
            let after_exit = svc
                .start_send(
                    &owner,
                    &created.session_id,
                    TerminalSendRequest::new("echo nope", true),
                )
                .err()
                .expect("send after exit must fail");
            assert_eq!(
                after_exit.terminal_code(),
                Some(TerminalErrorCode::SessionExited)
            );

            svc.close().unwrap();
        },
    );
}

// ---------------------------------------------------------------------------
// M2-020 tests: batch8 Advisory A3 & A5 regression coverage
// ---------------------------------------------------------------------------

#[test]
fn advisory_a3_spawn_merges_caller_and_pending_abort_for_dispose_and_caller_cancel() {
    run_with_timeout(
        "advisory_a3_spawn_merges_caller_and_pending_abort_for_dispose_and_caller_cancel",
        Duration::from_secs(10),
        || {
            // Helper registering a backend whose `spawn` blocks polling `spec.abort`.
            let make_polling_backend = |entered_tx: mpsc::Sender<()>,
                                        observed_abort: Arc<AtomicBool>| {
                Arc::new(StubBackend::with_hook("poll-abort", move |spec| {
                    let _ = entered_tx.send(());
                    let deadline = std::time::Instant::now() + Duration::from_secs(4);
                    while std::time::Instant::now() < deadline {
                        if spec
                            .abort
                            .as_ref()
                            .is_some_and(|flag| flag.load(Ordering::SeqCst))
                        {
                            observed_abort.store(true, Ordering::SeqCst);
                            return Err(TerminalError::aborted(
                                "backend observed merged abort",
                                "test::poll-abort",
                            ));
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    Ok(Arc::new(StubSession::new()))
                }))
            };

            // 1. dispose_owner interrupts spawn EVEN WHEN caller passed an un-aborted flag,
            //    and does not mutate the caller's flag.
            {
                let svc = Arc::new(TerminalSessionService::new());
                let owner = TerminalOwnerId::new("owner-a3-dispose").unwrap();
                svc.register_owner(owner.clone()).unwrap();

                let (entered_tx, entered_rx) = mpsc::channel();
                let observed_abort = Arc::new(AtomicBool::new(false));
                svc.register_backend(make_polling_backend(
                    entered_tx,
                    Arc::clone(&observed_abort),
                ))
                .unwrap();

                let caller_flag = Arc::new(AtomicBool::new(false));
                let svc_spawn = Arc::clone(&svc);
                let owner_spawn = owner.clone();
                let caller_for_spawn = Arc::clone(&caller_flag);
                let spawn_handle = thread::spawn(move || {
                    svc_spawn.spawn(
                        &owner_spawn,
                        TerminalSpawnRequest::new("poll-abort"),
                        Some(caller_for_spawn),
                    )
                });

                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("backend entered spawn");

                svc.dispose_owner(&owner).unwrap();
                let err = spawn_handle.join().unwrap().unwrap_err();
                assert!(
                    observed_abort.load(Ordering::SeqCst),
                    "backend must observe spec.abort flip on dispose_owner even when caller passed a separate flag"
                );
                assert!(
                    !caller_flag.load(Ordering::SeqCst),
                    "dispose_owner must not mutate the caller's abort flag"
                );
                assert_eq!(err.terminal_code(), Some(TerminalErrorCode::OwnerNotLive));

                Arc::try_unwrap(svc).ok().unwrap().close().unwrap();
            }

            // 2. dispose_owner interrupts spawn when caller passed `None` (pure pending.abort path).
            {
                let svc = Arc::new(TerminalSessionService::new());
                let owner = TerminalOwnerId::new("owner-a3-dispose-none").unwrap();
                svc.register_owner(owner.clone()).unwrap();

                let (entered_tx, entered_rx) = mpsc::channel();
                let observed_abort = Arc::new(AtomicBool::new(false));
                svc.register_backend(make_polling_backend(
                    entered_tx,
                    Arc::clone(&observed_abort),
                ))
                .unwrap();

                let svc_spawn = Arc::clone(&svc);
                let owner_spawn = owner.clone();
                let spawn_handle = thread::spawn(move || {
                    svc_spawn.spawn(&owner_spawn, TerminalSpawnRequest::new("poll-abort"), None)
                });

                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("backend entered spawn");

                svc.dispose_owner(&owner).unwrap();
                let err = spawn_handle.join().unwrap().unwrap_err();
                assert!(
                    observed_abort.load(Ordering::SeqCst),
                    "backend must observe spec.abort flip on dispose_owner when caller passed None"
                );
                assert_eq!(err.terminal_code(), Some(TerminalErrorCode::OwnerNotLive));

                Arc::try_unwrap(svc).ok().unwrap().close().unwrap();
            }

            // 3. External caller abort interrupts an in-flight spawn via the merged spec.abort.
            {
                let svc = Arc::new(TerminalSessionService::new());
                let owner = TerminalOwnerId::new("owner-a3-caller").unwrap();
                svc.register_owner(owner.clone()).unwrap();

                let (entered_tx, entered_rx) = mpsc::channel();
                let observed_abort = Arc::new(AtomicBool::new(false));
                svc.register_backend(make_polling_backend(
                    entered_tx,
                    Arc::clone(&observed_abort),
                ))
                .unwrap();

                let caller_flag = Arc::new(AtomicBool::new(false));
                let svc_spawn = Arc::clone(&svc);
                let owner_spawn = owner.clone();
                let caller_for_spawn = Arc::clone(&caller_flag);
                let spawn_handle = thread::spawn(move || {
                    svc_spawn.spawn(
                        &owner_spawn,
                        TerminalSpawnRequest::new("poll-abort"),
                        Some(caller_for_spawn),
                    )
                });

                entered_rx
                    .recv_timeout(Duration::from_secs(2))
                    .expect("backend entered spawn");

                caller_flag.store(true, Ordering::SeqCst);
                let err = spawn_handle.join().unwrap().unwrap_err();
                assert!(
                    observed_abort.load(Ordering::SeqCst),
                    "backend must observe spec.abort flip when caller aborts mid-spawn"
                );
                assert_eq!(err.code, TerminalErrorKind::Aborted);

                Arc::try_unwrap(svc).ok().unwrap().close().unwrap();
            }
        },
    );
}

struct BlockingSendSession {
    entered_tx: Mutex<Option<mpsc::Sender<()>>>,
    release_rx: Mutex<Option<mpsc::Receiver<()>>>,
    fail_next: AtomicBool,
}

impl BlockingSendSession {
    fn new(entered_tx: mpsc::Sender<()>, release_rx: mpsc::Receiver<()>) -> Self {
        Self {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
            fail_next: AtomicBool::new(false),
        }
    }
}

impl TerminalBackendSession for BlockingSendSession {
    fn motd(&self) -> &str {
        "blocking-send ready"
    }

    fn pid(&self) -> Option<u32> {
        Some(456)
    }

    fn start_send(
        &self,
        _request: TerminalSendRequest,
    ) -> Result<Arc<dyn TerminalSendOperation>, TerminalError> {
        if let Some(tx) = self.entered_tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        if let Some(rx) = self.release_rx.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if self.fail_next.swap(false, Ordering::SeqCst) {
            return Err(TerminalError::io_error(
                "simulated start_send failure",
                "successful backend start_send",
                "injected backend error",
                "test::BlockingSendSession::start_send",
                "retry send",
            ));
        }
        let op = Arc::new(StubSendOp::pending());
        op.settle_ok("blocking-send done");
        Ok(op)
    }

    fn read(&self, _request: TerminalReadRequest) -> Result<TerminalReadResult, TerminalError> {
        Ok(TerminalReadResult {
            text: "ok".to_owned(),
            total_lines: 1,
            line_begin: 0,
            line_end: 1,
            truncated: false,
        })
    }

    fn signal(&self, _signal: TerminalSignal) -> Result<TerminalSignalResult, TerminalError> {
        Ok(TerminalSignalResult {
            delivered: true,
            target_pgid: 456,
        })
    }

    fn status(&self) -> TerminalSessionStatus {
        TerminalSessionStatus::Running
    }

    fn close_session(&self, _reason: &str) -> Result<(), TerminalError> {
        Ok(())
    }
}

#[test]
fn advisory_a5_start_send_releases_registry_lock_for_other_sessions() {
    run_with_timeout(
        "advisory_a5_start_send_releases_registry_lock_for_other_sessions",
        Duration::from_secs(10),
        || {
            let svc = Arc::new(TerminalSessionService::new());
            let owner = TerminalOwnerId::new("owner-a5").unwrap();
            svc.register_owner(owner.clone()).unwrap();

            let (entered_tx, entered_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let slow_sess = Arc::new(BlockingSendSession::new(entered_tx, release_rx));
            let slow_sess_for_hook = Arc::clone(&slow_sess);
            svc.register_backend(Arc::new(StubBackend::with_hook("slow-send", move |_| {
                Ok(slow_sess_for_hook.clone())
            })))
            .unwrap();
            svc.register_backend(Arc::new(StubBackend::new("fast-send")))
                .unwrap();

            let slow_spawned = svc
                .spawn(&owner, TerminalSpawnRequest::new("slow-send"), None)
                .unwrap();
            let fast_spawned = svc
                .spawn(&owner, TerminalSpawnRequest::new("fast-send"), None)
                .unwrap();

            let svc_t = Arc::clone(&svc);
            let owner_t = owner.clone();
            let slow_id_t = slow_spawned.session_id.clone();
            let slow_thread = thread::spawn(move || {
                svc_t.start_send(
                    &owner_t,
                    &slow_id_t,
                    TerminalSendRequest::new("echo slow", true),
                )
            });

            // Wait until `slow_sess.start_send` is actively blocking inside the backend.
            entered_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("slow backend entered start_send");

            // Unrelated registry operations MUST proceed immediately while `slow_sess.start_send`
            // is blocked (proving `self.state` lock was released before invoking backend).
            assert_eq!(svc.list(&owner).len(), 2);
            assert_eq!(
                svc.read(
                    &owner,
                    &fast_spawned.session_id,
                    TerminalReadRequest::default(),
                )
                .unwrap()
                .text,
                "0:0"
            );
            assert!(
                svc.signal(&owner, &fast_spawned.session_id, TerminalSignal::SigInt)
                    .unwrap()
                    .delivered
            );
            let fast_op = svc
                .start_send(
                    &owner,
                    &fast_spawned.session_id,
                    TerminalSendRequest::new("echo fast", true),
                )
                .unwrap();
            assert!(fast_op.cancel());
            let _ = fast_op.wait().unwrap();

            // A concurrent `start_send` on the SAME slow session MUST immediately fail with
            // SEND_ACTIVE (proving atomic per-session ActiveSendSlot::Starting reservation).
            let dup_err = svc
                .start_send(
                    &owner,
                    &slow_spawned.session_id,
                    TerminalSendRequest::new("echo concurrent", true),
                )
                .err()
                .expect("duplicate start_send on same session must fail with SEND_ACTIVE");
            assert_eq!(dup_err.terminal_code(), Some(TerminalErrorCode::SendActive));

            // Release the blocked backend and verify the original send settles cleanly.
            release_tx.send(()).unwrap();
            let slow_op = slow_thread.join().unwrap().unwrap();
            assert_eq!(slow_op.wait().unwrap().viewport, "blocking-send done");

            // Verify error rollback clears `ActiveSendSlot::Starting` so a retry succeeds.
            slow_sess.fail_next.store(true, Ordering::SeqCst);
            let injected_err = svc
                .start_send(
                    &owner,
                    &slow_spawned.session_id,
                    TerminalSendRequest::new("echo fail", true),
                )
                .err()
                .expect("injected backend failure");
            assert_eq!(injected_err.code, TerminalErrorKind::IoError);

            let retry_op = svc
                .start_send(
                    &owner,
                    &slow_spawned.session_id,
                    TerminalSendRequest::new("echo retry", true),
                )
                .unwrap();
            assert_eq!(retry_op.wait().unwrap().viewport, "blocking-send done");

            Arc::try_unwrap(svc).ok().unwrap().close().unwrap();
        },
    );
}
