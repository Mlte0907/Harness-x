//! Immutable command-line snapshot (`CmdlineArgs`), bounded exit recorder (`AppExit`),
//! one-shot startup readiness signal (`AppReady`), and terminal parse dispatch semantics.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:15-21` (`CmdlineArgs`: immutable verbatim
//!     inner argument snapshot in argv order)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:24-31` (`AppExit`: bounded exit request)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:34-43` (`AppReady`: `onReady` one-shot
//!     listener returning disposer; failed or uncommitted startup never invokes listeners)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:55-75` (`CmdlineHost`, `provideCmdline`)
//!   - `upstream/dsh/packages/boot/cmdline/src/index.ts:132-168` (`parseCmdline`: help, version,
//!     and rejected arguments are terminal — action never runs and `appExit` is requested)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient stdio/exit side effects)
//!   - `upstream/blood-guide/ownership.txt:39-48` (`#[must_use]` `Disposable` cancellation handle)
//!   - `upstream/blood-guide/style.txt:36-46` (discriminated `CmdlineOutcome` / `TerminalOutcome`)
//! - **Own design (`own-design`)**:
//!   - `CmdlineArgs`, `AppExit`, and `AppReady` implement `harness_cordis::Service` so they can
//!     be provided onto `Context` via `provide_cmdline` before tree entries mount, mirroring DSH's
//!     `declare module '@deepseek-ai/cordis'` augmentation without JS prototypes or Commander.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_cordis::{Context, Disposable, Service};
use harness_types::{ErrorCode, HarnessError};

/// Immutable snapshot of an invocation's verbatim inner arguments in argv order.
///
/// Mirrors `interface CmdlineArgs` (`upstream/dsh/packages/boot/cmdline/src/index.ts:15-21`) and
/// `Object.freeze([...host.args])` in `provideCmdline` (`index.ts:70`): mutating the caller's
/// original buffer after construction can never affect the snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmdlineArgs {
    snapshot: Arc<[String]>,
}

impl CmdlineArgs {
    /// Freeze `args` into an immutable snapshot preserving exact order.
    pub fn new<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let collected: Vec<String> = args.into_iter().map(Into::into).collect();
        Self {
            snapshot: Arc::from(collected.into_boxed_slice()),
        }
    }

    /// Empty argument snapshot (honest answer when an invocation carried no inner arguments).
    pub fn empty() -> Self {
        Self::new(std::iter::empty::<String>())
    }

    /// Read the immutable inner arguments in argv order; never consumes or mutates them.
    pub fn get(&self) -> &[String] {
        &self.snapshot
    }

    /// Number of inner arguments.
    pub fn len(&self) -> usize {
        self.snapshot.len()
    }

    /// Returns `true` when no inner arguments were supplied.
    pub fn is_empty(&self) -> bool {
        self.snapshot.is_empty()
    }
}

impl Service for CmdlineArgs {
    fn name(&self) -> &str {
        "cmdlineArgs"
    }
}

type ExitCallback = Arc<dyn Fn(i32) + Send + Sync>;

/// Bounded process-exit request recorder owned by the launcher.
///
/// Mirrors `interface AppExit` (`upstream/dsh/packages/boot/cmdline/src/index.ts:24-31`).
/// Recording exit requests instead of calling `std::process::exit` directly keeps library code
/// 100% pure and testable (Invariant #3).
#[derive(Clone)]
pub struct AppExit {
    codes: Arc<Mutex<Vec<i32>>>,
    callback: Option<ExitCallback>,
}

impl Default for AppExit {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AppExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let codes = self
            .codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .clone();
        f.debug_struct("AppExit")
            .field("requested_codes", &codes)
            .field("has_callback", &self.callback.is_some())
            .finish()
    }
}

impl AppExit {
    /// Construct an [`AppExit`] recorder with no external callback.
    pub fn new() -> Self {
        Self {
            codes: Arc::new(Mutex::new(Vec::new())),
            callback: None,
        }
    }

    /// Construct an [`AppExit`] that records every requested exit code AND invokes `callback`
    /// outside the internal lock.
    pub fn with_callback<F>(callback: F) -> Self
    where
        F: Fn(i32) + Send + Sync + 'static,
    {
        Self {
            codes: Arc::new(Mutex::new(Vec::new())),
            callback: Some(Arc::new(callback)),
        }
    }

    /// Request bounded shutdown with process exit code `code`.
    pub fn request(&self, code: i32) {
        self.codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .push(code);
        if let Some(ref cb) = self.callback {
            cb(code);
        }
    }

    /// Snapshot all requested exit codes in exact request order.
    pub fn requested_codes(&self) -> Vec<i32> {
        self.codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .clone()
    }

    /// Return the first requested exit code, if any.
    pub fn first_code(&self) -> Option<i32> {
        self.codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .first()
            .copied()
    }

    /// Return the most recent requested exit code, if any.
    pub fn last_code(&self) -> Option<i32> {
        self.codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .last()
            .copied()
    }

    /// Returns `true` when at least one exit request has been recorded.
    pub fn is_requested(&self) -> bool {
        !self
            .codes
            .lock()
            .expect("AppExit codes mutex poisoned")
            .is_empty()
    }
}

impl Service for AppExit {
    fn name(&self) -> &str {
        "appExit"
    }
}

type ReadyListener = Box<dyn FnOnce() + Send + 'static>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadyStatus {
    Pending,
    Committed,
    Failed,
}

struct AppReadyState {
    status: ReadyStatus,
    listeners: BTreeMap<u64, ReadyListener>,
}

/// One-shot successful application-startup signal owned by the launcher.
///
/// Mirrors `interface AppReady` (`upstream/dsh/packages/boot/cmdline/src/index.ts:34-43`):
/// - Listeners registered via [`Self::on_ready`] run **at most once** when [`Self::commit`]
///   commits successful startup.
/// - Disposing the returned [`Disposable`] before [`Self::commit`] cancels the pending listener so
///   it is never invoked.
/// - A failed ([`Self::fail`]) or uncommitted startup NEVER calls any listener.
#[derive(Clone)]
pub struct AppReady {
    state: Arc<Mutex<AppReadyState>>,
    next_id: Arc<AtomicU64>,
}

impl Default for AppReady {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for AppReady {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.state.lock().expect("AppReady state mutex poisoned");
        f.debug_struct("AppReady")
            .field("status", &guard.status)
            .field("pending_listeners", &guard.listeners.len())
            .finish()
    }
}

impl AppReady {
    /// Create a pending [`AppReady`] signal (not yet committed or failed).
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(AppReadyState {
                status: ReadyStatus::Pending,
                listeners: BTreeMap::new(),
            })),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Register a one-shot listener to run once successful startup is committed.
    ///
    /// - While pending: stores the listener and returns a [`Disposable`] that cancels it if
    ///   disposed before [`Self::commit`].
    /// - If startup already committed: invokes `listener` immediately once outside the lock and
    ///   returns a no-op [`Disposable`].
    /// - If startup already failed: drops `listener` without calling it and returns a no-op
    ///   [`Disposable`].
    pub fn on_ready<F>(&self, listener: F) -> Disposable
    where
        F: FnOnce() + Send + 'static,
    {
        let status = {
            let mut guard = self.state.lock().expect("AppReady state mutex poisoned");
            match guard.status {
                ReadyStatus::Pending => {
                    let id = self.next_id.fetch_add(1, Ordering::SeqCst);
                    guard.listeners.insert(id, Box::new(listener));
                    let state = Arc::clone(&self.state);
                    return Disposable::new(format!("appReady.on_ready({id})"), move || {
                        let mut g = state.lock().expect("AppReady state mutex poisoned");
                        g.listeners.remove(&id);
                        Ok(())
                    });
                }
                other => other,
            }
        };

        if status == ReadyStatus::Committed {
            listener();
        }
        Disposable::noop("appReady.on_ready(settled)")
    }

    /// Commit successful startup once, draining and firing every non-cancelled pending listener in
    /// registration order outside the internal lock.
    ///
    /// Returns `true` if this call performed the transition from `Pending` to `Committed`, or
    /// `false` if already committed or failed (idempotent; listeners never fire twice).
    pub fn commit(&self) -> bool {
        let pending: Vec<ReadyListener> = {
            let mut guard = self.state.lock().expect("AppReady state mutex poisoned");
            if guard.status != ReadyStatus::Pending {
                return false;
            }
            guard.status = ReadyStatus::Committed;
            let drained = std::mem::take(&mut guard.listeners);
            drained.into_values().collect()
        };

        for listener in pending {
            listener();
        }
        true
    }

    /// Mark startup as failed/terminated without committing, dropping all pending listeners so
    /// none of them ever run.
    ///
    /// Returns `true` if this call transitioned from `Pending` to `Failed`, or `false` if already
    /// settled.
    pub fn fail(&self) -> bool {
        let mut guard = self.state.lock().expect("AppReady state mutex poisoned");
        if guard.status != ReadyStatus::Pending {
            return false;
        }
        guard.status = ReadyStatus::Failed;
        guard.listeners.clear();
        true
    }

    /// Returns `true` once [`Self::commit`] has committed startup.
    pub fn is_committed(&self) -> bool {
        self.state
            .lock()
            .expect("AppReady state mutex poisoned")
            .status
            == ReadyStatus::Committed
    }

    /// Returns `true` once [`Self::fail`] has rejected startup.
    pub fn is_failed(&self) -> bool {
        self.state
            .lock()
            .expect("AppReady state mutex poisoned")
            .status
            == ReadyStatus::Failed
    }

    /// Number of pending listeners currently queued awaiting [`Self::commit`].
    pub fn pending_listeners(&self) -> usize {
        self.state
            .lock()
            .expect("AppReady state mutex poisoned")
            .listeners
            .len()
    }
}

impl Service for AppReady {
    fn name(&self) -> &str {
        "appReady"
    }
}

/// Launcher facts provided on the root [`Context`] before any tree entry mounts.
///
/// Mirrors `interface CmdlineHost` (`upstream/dsh/packages/boot/cmdline/src/index.ts:55-62`).
#[derive(Debug, Clone)]
pub struct CmdlineHost {
    /// Verbatim inner arguments in argv order (frozen into [`CmdlineArgs`] by [`provide_cmdline`]).
    pub args: Vec<String>,
    /// Bounded exit request handle.
    pub exit: AppExit,
    /// Optional startup readiness signal.
    pub ready: Option<AppReady>,
}

impl CmdlineHost {
    /// Construct a [`CmdlineHost`] from `args` and `exit` without an [`AppReady`] signal.
    pub fn new<I, S>(args: I, exit: AppExit) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            args: args.into_iter().map(Into::into).collect(),
            exit,
            ready: None,
        }
    }

    /// Attach an [`AppReady`] signal.
    pub fn with_ready(mut self, ready: AppReady) -> Self {
        self.ready = Some(ready);
        self
    }
}

/// Provide launcher facts (`cmdlineArgs`, `appExit`, and optional `appReady`) on `ctx` before any
/// tree entry mounts, freezing `host.args` into an immutable [`CmdlineArgs`] snapshot.
///
/// Mirrors `provideCmdline(ctx, host)` (`upstream/dsh/packages/boot/cmdline/src/index.ts:69-74`).
/// Returns the service registration [`Disposable`] handles for explicit cleanup (Invariant #4).
pub fn provide_cmdline(ctx: &Context, host: CmdlineHost) -> Result<Vec<Disposable>, HarnessError> {
    let mut disposables = Vec::with_capacity(3);
    let snapshot = CmdlineArgs::new(host.args);
    disposables.push(ctx.provide_service(snapshot)?);
    disposables.push(ctx.provide_service(host.exit)?);
    if let Some(ready) = host.ready {
        disposables.push(ctx.provide_service(ready)?);
    }
    Ok(disposables)
}

/// Terminal parse outcomes that request bounded exit and NEVER execute the command's action.
///
/// Mirrors DSH `parseCmdline` terminal control flow
/// (`upstream/dsh/packages/boot/cmdline/src/index.ts:137-143,162-167`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TerminalOutcome {
    /// Help text printed; launcher exit code `0`.
    Help(String),
    /// Version text printed; launcher exit code `0`.
    Version(String),
    /// Grammar or action-validation rejection; launcher exit code `1`.
    Rejected(HarnessError),
}

impl TerminalOutcome {
    /// Process exit code associated with this terminal outcome (`0` for help/version, `1` for
    /// rejection).
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::Help(_) | Self::Version(_) => 0,
            Self::Rejected(_) => 1,
        }
    }
}

/// Outcome of parsing command-line arguments: either parsed payload ready for action execution, or
/// a [`TerminalOutcome`] that skips the action and requests `AppExit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CmdlineOutcome<T> {
    /// Arguments parsed cleanly; action may run with `T`.
    Parsed(T),
    /// Terminal outcome (`Help`, `Version`, or `Rejected`); action MUST NOT run.
    Terminal(TerminalOutcome),
}

/// Run `action` ONLY when `outcome` is [`CmdlineOutcome::Parsed`]; for any [`TerminalOutcome`],
/// request the matching exit code on `ctx`'s `appExit` without running `action`.
///
/// Fails loud with `ErrorCode::InvalidState` when the launcher did not provide both `cmdlineArgs`
/// and `appExit` on `ctx` (mirroring `cmdline/src/index.ts:152-156`).
pub fn dispatch_cmdline_action<T, R, F>(
    ctx: &Context,
    outcome: CmdlineOutcome<T>,
    action: F,
) -> Result<Option<R>, HarnessError>
where
    F: FnOnce(T) -> Result<R, HarnessError>,
{
    let _args = ctx.locate::<CmdlineArgs>("cmdlineArgs").map_err(|_| {
        HarnessError::new(
            ErrorCode::InvalidState,
            "launcher-provided `cmdlineArgs` service on Context",
            "missing `cmdlineArgs` on Context",
            "harness-cli::cmdline::dispatch_cmdline_action (upstream: packages/boot/cmdline/src/index.ts:154)",
            "call `provide_cmdline(ctx, host)` before dispatching command-line actions",
        )
    })?;
    let exit = ctx.locate::<AppExit>("appExit").map_err(|_| {
        HarnessError::new(
            ErrorCode::InvalidState,
            "launcher-provided `appExit` service on Context",
            "missing `appExit` on Context",
            "harness-cli::cmdline::dispatch_cmdline_action (upstream: packages/boot/cmdline/src/index.ts:154)",
            "call `provide_cmdline(ctx, host)` before dispatching command-line actions",
        )
    })?;

    match outcome {
        CmdlineOutcome::Parsed(value) => action(value).map(Some),
        CmdlineOutcome::Terminal(terminal) => {
            exit.request(terminal.exit_code());
            match terminal {
                TerminalOutcome::Help(_) | TerminalOutcome::Version(_) => Ok(None),
                TerminalOutcome::Rejected(err) => Err(err),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[test]
    fn cmdline_args_snapshot_is_immutable_after_caller_mutation() {
        let ctx = Context::root();
        let mut raw = vec!["--resume".to_owned(), "abc".to_owned()];
        let host = CmdlineHost::new(raw.clone(), AppExit::new());
        let disps = provide_cmdline(&ctx, host).unwrap();

        // Mutating caller's Vec afterwards cannot affect the provided snapshot.
        raw.push("--tampered".to_owned());
        raw[0] = "--mutated".to_owned();

        let args = ctx.locate::<CmdlineArgs>("cmdlineArgs").unwrap();
        assert_eq!(args.get(), &["--resume", "abc"]);
        assert_eq!(args.len(), 2);
        assert!(!args.is_empty());

        // Reading multiple times is non-consuming and identical.
        assert_eq!(args.get(), &["--resume", "abc"]);

        for d in disps {
            d.dispose().unwrap();
        }
    }

    #[test]
    fn app_ready_fires_once_supports_cancellation_and_never_fires_when_uncommitted_or_failed() {
        // 1. Pending listeners fire once in order on commit; cancelled listener never fires.
        let ready = AppReady::new();
        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let l1 = Arc::clone(&log);
        let _d1 = ready.on_ready(move || l1.lock().unwrap().push("first"));
        let l2 = Arc::clone(&log);
        let d2 = ready.on_ready(move || l2.lock().unwrap().push("cancelled"));
        let l3 = Arc::clone(&log);
        let _d3 = ready.on_ready(move || l3.lock().unwrap().push("third"));

        assert_eq!(ready.pending_listeners(), 3);
        d2.dispose().unwrap();
        assert_eq!(ready.pending_listeners(), 2);
        assert!(log.lock().unwrap().is_empty(), "must not fire before commit");

        assert!(ready.commit());
        assert!(!ready.commit(), "second commit is a no-op");
        assert!(ready.is_committed());
        assert_eq!(*log.lock().unwrap(), vec!["first", "third"]);

        // Late registration after commit runs immediately once.
        let l4 = Arc::clone(&log);
        let d4 = ready.on_ready(move || l4.lock().unwrap().push("late"));
        d4.dispose().unwrap();
        assert_eq!(*log.lock().unwrap(), vec!["first", "third", "late"]);

        // 2. Failed startup clears listeners and never invokes them (including later registrations).
        let failed_ready = AppReady::new();
        let fired = Arc::new(AtomicUsize::new(0));
        let f1 = Arc::clone(&fired);
        let _df = failed_ready.on_ready(move || {
            f1.fetch_add(1, Ordering::SeqCst);
        });
        assert!(failed_ready.fail());
        assert!(failed_ready.is_failed());
        assert!(!failed_ready.commit(), "commit after fail must not fire");
        let f2 = Arc::clone(&fired);
        let _df2 = failed_ready.on_ready(move || {
            f2.fetch_add(1, Ordering::SeqCst);
        });
        assert_eq!(fired.load(Ordering::SeqCst), 0);

        // 3. Uncommitted AppReady dropped without commit never invokes listeners.
        let uncommitted_fired = Arc::new(AtomicBool::new(false));
        {
            let uncommitted = AppReady::new();
            let flag = Arc::clone(&uncommitted_fired);
            let _du = uncommitted.on_ready(move || flag.store(true, Ordering::SeqCst));
        }
        assert!(!uncommitted_fired.load(Ordering::SeqCst));
    }

    #[test]
    fn dispatch_cmdline_action_skips_action_on_terminal_outcomes_and_requires_launcher_services() {
        // Missing launcher services fails loud.
        let bare = Context::root();
        let missing = dispatch_cmdline_action(&bare, CmdlineOutcome::Parsed(1), |v| Ok(v))
            .unwrap_err();
        assert_eq!(missing.code, ErrorCode::InvalidState);

        let ctx = Context::root();
        let exit = AppExit::new();
        let disps = provide_cmdline(&ctx, CmdlineHost::new(["--help"], exit.clone())).unwrap();
        let action_ran = Arc::new(AtomicBool::new(false));

        // Help terminal -> exit 0, action does NOT run.
        let ran_c = Arc::clone(&action_ran);
        let res = dispatch_cmdline_action(
            &ctx,
            CmdlineOutcome::<()>::Terminal(TerminalOutcome::Help("usage".into())),
            move |_| {
                ran_c.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
        assert!(res.is_none());
        assert!(!action_ran.load(Ordering::SeqCst));
        assert_eq!(exit.requested_codes(), vec![0]);

        // Version terminal -> exit 0, action does NOT run.
        let ran_c = Arc::clone(&action_ran);
        let res = dispatch_cmdline_action(
            &ctx,
            CmdlineOutcome::<()>::Terminal(TerminalOutcome::Version("0.1.0-dev.1".into())),
            move |_| {
                ran_c.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap();
        assert!(res.is_none());
        assert!(!action_ran.load(Ordering::SeqCst));
        assert_eq!(exit.requested_codes(), vec![0, 0]);

        // Rejected terminal -> exit 1, returns Err, action does NOT run.
        let ran_c = Arc::clone(&action_ran);
        let err = dispatch_cmdline_action(
            &ctx,
            CmdlineOutcome::<()>::Terminal(TerminalOutcome::Rejected(HarnessError::new(
                ErrorCode::InvalidInput,
                "known flag",
                "unknown flag --bogus",
                "test::cmdline",
                "pass --help",
            ))),
            move |_| {
                ran_c.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(!action_ran.load(Ordering::SeqCst));
        assert_eq!(exit.requested_codes(), vec![0, 0, 1]);

        // Parsed -> runs action, does not request exit.
        let ran_c = Arc::clone(&action_ran);
        let ok = dispatch_cmdline_action(&ctx, CmdlineOutcome::Parsed(42), move |n| {
            ran_c.store(true, Ordering::SeqCst);
            Ok(n * 2)
        })
        .unwrap();
        assert_eq!(ok, Some(84));
        assert!(action_ran.load(Ordering::SeqCst));
        assert_eq!(exit.requested_codes(), vec![0, 0, 1]);

        for d in disps {
            d.dispose().unwrap();
        }
    }
}
