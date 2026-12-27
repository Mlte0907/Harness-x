//! Approval policy, closed approval outcome vocabulary, deterministic request-id seam,
//! synchronous answerer chain, and injected audit sink ported from DSH `user-approval`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts:17-59` (`ApprovalRequestId`,
//!     `ApprovalOutcome`, `SessionEventMap['approval/asked' | 'approval/decided']` paired audit
//!     contract: exactly one `decided` per `asked`)
//!   - `upstream/dsh/packages/interaction/user-approval/src/types.ts:62-92` (`ApprovalRequestEvent`,
//!     `'approval/request'` waterfall semantics)
//!   - `upstream/dsh/packages/interaction/user-approval/src/index.ts:57-73,127-147,237-338`
//!     (`ApprovalPolicy`, `ApprovalRequest`, `ApprovalService`: policy-before-answerers,
//!     fail-closed `unavailable`, non-vocabulary return normalization)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for discrete states & reply variants)
//!   - `upstream/blood-guide/effects.txt:5-23` (injected `ApprovalLogSink`, zero ambient I/O or
//!     randomness)
//!   - `docs/blood-design.md` §1, §2, §3 & `AGENTS.md` §4 Invariants #1, #2, #3
//! - **Own design (`own-design`)**:
//!   - `ApprovalRequestId` is issued by `ApprovalService` using a deterministic monotonic `AtomicU64`
//!     counter (`approval-req-1`, ...) instead of `node:crypto::randomUUID()`, matching M1-004's
//!     deterministic internal ID convention for reproducible replay (Invariant #3).
//!   - Synchronous `ApprovalAnswerer` trait chain (`AnswererReply::Outcome | Delegate | RawOutcome`)
//!     replaces DSH's async Cordis `'approval/request'` waterfall in the pure-std M1 subset.
//!   - Answerer errors and non-vocabulary `RawOutcome` strings still append `Decided(Unavailable)`
//!     to preserve the 1:1 `asked`/`decided` audit invariant, AND return a structured `HarnessError`
//!     (exposed via `ApprovalRequestError::AnswererFailed` so callers like `ToolsService` can
//!     distinguish answerer faults from fatal `ApprovalLogSink` failures).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use harness_types::{ErrorCode, HarnessError, SessionId, ToolCallId};

/// Session approval policy applied before interactive answerers see a request.
///
/// Mirrors DSH `ApprovalPolicy` (`upstream/dsh/packages/interaction/user-approval/src/index.ts:68`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ApprovalPolicy {
    /// Delegate to composed answerers; with none available, fail closed (`Unavailable`).
    #[default]
    Ask,
    /// Never prompt anyone: every request resolves `Rejected` deterministically.
    Never,
}

impl ApprovalPolicy {
    /// Canonical wire string matching DSH (`"ask"` | `"never"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::Never => "never",
        }
    }
}

impl fmt::Display for ApprovalPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalPolicy {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ask" => Ok(Self::Ask),
            "never" => Ok(Self::Never),
            other => Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "\"ask\" or \"never\"",
                format!("{other:?}"),
                "harness-caps::approval::ApprovalPolicy::from_str",
                "use one of the canonical DSH approval policies: \"ask\" or \"never\"",
            )),
        }
    }
}

/// Closed approval outcomes; callers MUST fail closed on every variant except `AllowedOnce`.
///
/// Mirrors DSH `ApprovalOutcome` (`upstream/dsh/packages/interaction/user-approval/src/types.ts:32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApprovalOutcome {
    /// One-shot explicit grant for the requested action.
    AllowedOnce,
    /// Explicitly denied by user or `'never'` policy.
    Rejected,
    /// Request withdrawn / aborted before settlement.
    Cancelled,
    /// No answerer available or answerer failed (fail-closed).
    Unavailable,
}

impl ApprovalOutcome {
    /// Canonical wire string matching DSH (`"allowed-once"` | `"rejected"` | `"cancelled"` | `"unavailable"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowedOnce => "allowed-once",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "unavailable",
        }
    }

    /// Returns `true` only for `AllowedOnce`; every other outcome fails closed.
    pub const fn is_granted(self) -> bool {
        matches!(self, Self::AllowedOnce)
    }
}

impl fmt::Display for ApprovalOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalOutcome {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allowed-once" => Ok(Self::AllowedOnce),
            "rejected" => Ok(Self::Rejected),
            "cancelled" => Ok(Self::Cancelled),
            "unavailable" => Ok(Self::Unavailable),
            other => Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "one of \"allowed-once\", \"rejected\", \"cancelled\", \"unavailable\"",
                format!("{other:?}"),
                "harness-caps::approval::ApprovalOutcome::from_str",
                "supply a valid closed ApprovalOutcome value",
            )),
        }
    }
}

/// Service-issued nominal identifier pairing one `approval/asked` event with its matching
/// `approval/decided` event (`upstream/dsh/packages/interaction/user-approval/src/types.ts:17-26`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ApprovalRequestId(String);

impl ApprovalRequestId {
    /// Construct a validated non-empty [`ApprovalRequestId`].
    pub fn new(raw: impl Into<String>) -> Result<Self, HarnessError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(HarnessError::new(
                ErrorCode::InvalidId,
                "non-empty ApprovalRequestId",
                "empty string \"\"",
                "harness-caps::approval::ApprovalRequestId::new",
                "provide a non-empty string for ApprovalRequestId",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying request identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume this wrapper and return the owned `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for ApprovalRequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ApprovalRequestId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ApprovalRequestId {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Same-process permission question passed into [`ApprovalService::request`].
///
/// Mirrors `ApprovalRequestEvent` / `ApprovalRequest`
/// (`upstream/dsh/packages/interaction/user-approval/src/types.ts:62-75`, `index.ts:127-147`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// Tool whose operation requires a decision.
    pub tool_name: String,
    /// Exact tool call being decided, when available.
    pub call_id: Option<ToolCallId>,
    /// Human-readable reason explaining why approval is requested.
    pub reason: Option<String>,
    /// Optional session identity associated with this request (`own-design` lightweight stand-in
    /// for DSH `agent: Agent` to keep `harness-caps` free of `harness-core` cycles).
    pub session_id: Option<SessionId>,
}

impl ApprovalRequest {
    /// Create a new [`ApprovalRequest`] for `tool_name`.
    pub fn new(tool_name: impl Into<String>) -> Self {
        Self {
            tool_name: tool_name.into(),
            call_id: None,
            reason: None,
            session_id: None,
        }
    }

    /// Attach the exact [`ToolCallId`] being decided.
    pub fn with_call_id(mut self, call_id: ToolCallId) -> Self {
        self.call_id = Some(call_id);
        self
    }

    /// Attach a human-readable explanation for why approval is requested.
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// Attach an optional [`SessionId`].
    pub fn with_session_id(mut self, session_id: SessionId) -> Self {
        self.session_id = Some(session_id);
        self
    }
}

/// Log-only audit events emitted in strict 1:1 pairs by [`ApprovalService`]
/// (`upstream/dsh/packages/interaction/user-approval/src/types.ts:35-59`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalAuditEvent {
    /// Mirrors DSH `'approval/asked'` (`types.ts:43-48`).
    Asked {
        id: ApprovalRequestId,
        tool_name: String,
        call_id: Option<ToolCallId>,
        reason: Option<String>,
    },
    /// Mirrors DSH `'approval/decided'` (`types.ts:54-57`); emitted exactly once per `Asked`.
    Decided {
        id: ApprovalRequestId,
        outcome: ApprovalOutcome,
    },
}

impl ApprovalAuditEvent {
    /// Borrow the [`ApprovalRequestId`] pairing `Asked` and `Decided`.
    pub fn id(&self) -> &ApprovalRequestId {
        match self {
            Self::Asked { id, .. } | Self::Decided { id, .. } => id,
        }
    }

    /// Canonical DSH wire event name (`"approval/asked"` | `"approval/decided"`).
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Asked { .. } => "approval/asked",
            Self::Decided { .. } => "approval/decided",
        }
    }
}

/// Injected audit sink receiving paired `approval/asked` and `approval/decided` events
/// (`own-design`, Invariants #1 & #3: zero direct I/O).
pub trait ApprovalLogSink: Send + Sync {
    /// Persist/record one [`ApprovalAuditEvent`]. Failure aborts fail-closed.
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), HarnessError>;
}

/// Thread-safe in-memory [`ApprovalLogSink`] for deterministic tests and replay (`own-design`).
#[derive(Debug, Default)]
pub struct MemoryApprovalSink {
    events: Mutex<Vec<ApprovalAuditEvent>>,
}

impl MemoryApprovalSink {
    /// Create an empty in-memory approval audit sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded audit events in exact emission order.
    pub fn events(&self) -> Vec<ApprovalAuditEvent> {
        self.events
            .lock()
            .expect("MemoryApprovalSink mutex poisoned")
            .clone()
    }

    /// Number of recorded audit events.
    pub fn len(&self) -> usize {
        self.events
            .lock()
            .expect("MemoryApprovalSink mutex poisoned")
            .len()
    }

    /// Returns `true` when no events have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ApprovalLogSink for MemoryApprovalSink {
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), HarnessError> {
        self.events
            .lock()
            .expect("MemoryApprovalSink mutex poisoned")
            .push(event.clone());
        Ok(())
    }
}

/// Closure-backed [`ApprovalLogSink`] adapter (`own-design`).
pub struct FnApprovalSink<F> {
    callback: F,
}

impl<F> FnApprovalSink<F>
where
    F: Fn(&ApprovalAuditEvent) -> Result<(), HarnessError> + Send + Sync,
{
    /// Wrap a callback as an [`ApprovalLogSink`].
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> ApprovalLogSink for FnApprovalSink<F>
where
    F: Fn(&ApprovalAuditEvent) -> Result<(), HarnessError> + Send + Sync,
{
    fn record(&self, event: &ApprovalAuditEvent) -> Result<(), HarnessError> {
        (self.callback)(event)
    }
}

/// One synchronous answerer's reply in the [`ApprovalService`] chain (`own-design` synchronous
/// counterpart to DSH `'approval/request'` waterfall, `types.ts:86-91`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswererReply {
    /// Claim the request with one of the closed [`ApprovalOutcome`] values.
    Outcome(ApprovalOutcome),
    /// Delegate to the next registered answerer (mirrors calling `next()` in DSH).
    Delegate,
    /// Untrusted raw wire outcome string validated against the closed vocabulary (mirrors DSH
    /// `OUTCOMES.includes(outcome)` runtime guard, `index.ts:55,320`).
    RawOutcome(String),
}

/// Synchronous approval answerer callback (`own-design` synchronous counterpart to DSH
/// `'approval/request'` waterfall listener, `types.ts:86-91`).
pub trait ApprovalAnswerer: Send + Sync {
    /// Decide `request`, delegate to the next answerer, or return a structured error.
    fn answer(&self, request: &ApprovalRequest) -> Result<AnswererReply, HarnessError>;
}

/// Closure-backed [`ApprovalAnswerer`] adapter (`own-design`).
pub struct FnApprovalAnswerer<F> {
    callback: F,
}

impl<F> FnApprovalAnswerer<F>
where
    F: Fn(&ApprovalRequest) -> Result<AnswererReply, HarnessError> + Send + Sync,
{
    /// Wrap a closure as an [`ApprovalAnswerer`].
    pub fn new(callback: F) -> Self {
        Self { callback }
    }
}

impl<F> ApprovalAnswerer for FnApprovalAnswerer<F>
where
    F: Fn(&ApprovalRequest) -> Result<AnswererReply, HarnessError> + Send + Sync,
{
    fn answer(&self, request: &ApprovalRequest) -> Result<AnswererReply, HarnessError> {
        (self.callback)(request)
    }
}

/// Classified error returned by [`ApprovalService::request_classified`] so downstream callers
/// (e.g. `ToolsService`) can distinguish answerer faults from fatal audit-sink failures
/// (`own-design`, Invariants #1 & #2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalRequestError {
    /// Request failed input validation before `approval/asked` was recorded.
    InvalidRequest(HarnessError),
    /// An answerer errored or returned an invalid outcome; `approval/decided(unavailable)` WAS
    /// recorded to preserve the 1:1 audit pair.
    AnswererFailed {
        id: ApprovalRequestId,
        error: HarnessError,
    },
    /// Injected [`ApprovalLogSink`] failed while recording `approval/asked` or `approval/decided`.
    /// Callers MUST fail closed and abort without treating this as a normal denial.
    AuditSinkFailed(HarnessError),
}

impl ApprovalRequestError {
    /// Convert into the underlying structured [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        match self {
            Self::InvalidRequest(e)
            | Self::AnswererFailed { error: e, .. }
            | Self::AuditSinkFailed(e) => e,
        }
    }
}

struct ApprovalServiceState {
    policy: ApprovalPolicy,
    answerers: BTreeMap<u64, Arc<dyn ApprovalAnswerer>>,
}

/// Approval capability seam enforcing session policy before answerers, deterministic
/// `ApprovalRequestId` issuance, paired `approval/asked` + `approval/decided` audit logging, and
/// fail-closed settlement when answerers are missing, throw, or return non-vocabulary values.
///
/// Mirrors `class ApprovalService`
/// (`upstream/dsh/packages/interaction/user-approval/src/index.ts:169-346`) in the synchronous
/// pure-std M1 subset.
#[derive(Clone)]
pub struct ApprovalService {
    state: Arc<Mutex<ApprovalServiceState>>,
    next_request_seq: Arc<AtomicU64>,
    next_answerer_id: Arc<AtomicU64>,
    sink: Arc<dyn ApprovalLogSink>,
}

impl fmt::Debug for ApprovalService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self
            .state
            .lock()
            .expect("ApprovalService state mutex poisoned");
        f.debug_struct("ApprovalService")
            .field("policy", &guard.policy)
            .field("answerer_count", &guard.answerers.len())
            .finish()
    }
}

impl ApprovalService {
    /// Construct an [`ApprovalService`] defaulting to [`ApprovalPolicy::Ask`] with mandatory
    /// injected [`ApprovalLogSink`] (Invariant #1 & #3).
    pub fn new(sink: Arc<dyn ApprovalLogSink>) -> Self {
        Self {
            state: Arc::new(Mutex::new(ApprovalServiceState {
                policy: ApprovalPolicy::Ask,
                answerers: BTreeMap::new(),
            })),
            next_request_seq: Arc::new(AtomicU64::new(1)),
            next_answerer_id: Arc::new(AtomicU64::new(1)),
            sink,
        }
    }

    /// Configure the initial [`ApprovalPolicy`] (builder style).
    pub fn with_policy(self, policy: ApprovalPolicy) -> Self {
        self.set_policy(policy);
        self
    }

    /// Register an [`ApprovalAnswerer`] at the tail of the chain (builder style).
    pub fn with_answerer(self, answerer: Arc<dyn ApprovalAnswerer>) -> Self {
        let _ = self.add_answerer(answerer);
        self
    }

    /// Current effective [`ApprovalPolicy`].
    pub fn policy(&self) -> ApprovalPolicy {
        self.state
            .lock()
            .expect("ApprovalService state mutex poisoned")
            .policy
    }

    /// Update the effective [`ApprovalPolicy`] (`ApprovalPolicy::Ask` or `ApprovalPolicy::Never`).
    pub fn set_policy(&self, policy: ApprovalPolicy) {
        self.state
            .lock()
            .expect("ApprovalService state mutex poisoned")
            .policy = policy;
    }

    /// Append an [`ApprovalAnswerer`] to the synchronous chain and return its registration id.
    pub fn add_answerer(&self, answerer: Arc<dyn ApprovalAnswerer>) -> u64 {
        let id = self.next_answerer_id.fetch_add(1, Ordering::SeqCst);
        self.state
            .lock()
            .expect("ApprovalService state mutex poisoned")
            .answerers
            .insert(id, answerer);
        id
    }

    /// Remove a previously registered answerer by id; returns `true` if removed.
    pub fn remove_answerer(&self, id: u64) -> bool {
        self.state
            .lock()
            .expect("ApprovalService state mutex poisoned")
            .answerers
            .remove(&id)
            .is_some()
    }

    /// Ask the approval seam to decide `req`, issuing a deterministic [`ApprovalRequestId`] and
    /// emitting a strict 1:1 `approval/asked` + `approval/decided` audit pair.
    ///
    /// - `ApprovalPolicy::Never` settles `Ok(ApprovalOutcome::Rejected)` before calling answerers.
    /// - Empty chain / all delegating settles `Ok(ApprovalOutcome::Unavailable)` (fail-closed).
    /// - Answerer error or invalid `RawOutcome` STILL appends `Decided(Unavailable)` and returns
    ///   `Err(HarnessError)`.
    /// - Audit sink failure aborts fail-closed with `Err(HarnessError)`.
    pub fn request(&self, req: &ApprovalRequest) -> Result<ApprovalOutcome, HarnessError> {
        self.request_classified(req)
            .map_err(ApprovalRequestError::into_harness_error)
    }

    /// Like [`Self::request`], preserving explicit distinction between invalid requests,
    /// answerer failures (which still logged `Decided(Unavailable)`), and audit-sink failures.
    pub fn request_classified(
        &self,
        req: &ApprovalRequest,
    ) -> Result<ApprovalOutcome, ApprovalRequestError> {
        if req.tool_name.trim().is_empty() {
            return Err(ApprovalRequestError::InvalidRequest(HarnessError::new(
                ErrorCode::InvalidInput,
                "non-empty ApprovalRequest.tool_name",
                format!("{:?}", req.tool_name),
                "harness-caps::approval::ApprovalService::request",
                "supply the non-empty tool name requiring approval",
            )));
        }

        let id = self.next_request_id();
        self.sink
            .record(&ApprovalAuditEvent::Asked {
                id: id.clone(),
                tool_name: req.tool_name.clone(),
                call_id: req.call_id.clone(),
                reason: req.reason.clone(),
            })
            .map_err(ApprovalRequestError::AuditSinkFailed)?;

        // Snapshot policy and answerer chain under a brief lock, then release before invoking
        // any callbacks or sink writes.
        let (policy, answerers) = {
            let guard = self
                .state
                .lock()
                .expect("ApprovalService state mutex poisoned");
            let chain: Vec<Arc<dyn ApprovalAnswerer>> =
                guard.answerers.values().cloned().collect();
            (guard.policy, chain)
        };

        // Policy `'never'` rejects deterministically BEFORE any answerer runs (index.ts:297-302).
        if policy == ApprovalPolicy::Never {
            self.record_decided(&id, ApprovalOutcome::Rejected, None)?;
            return Ok(ApprovalOutcome::Rejected);
        }

        for answerer in &answerers {
            match answerer.answer(req) {
                Ok(AnswererReply::Delegate) => continue,
                Ok(AnswererReply::Outcome(outcome)) => {
                    self.record_decided(&id, outcome, None)?;
                    return Ok(outcome);
                }
                Ok(AnswererReply::RawOutcome(raw)) => match raw.parse::<ApprovalOutcome>() {
                    Ok(outcome) => {
                        self.record_decided(&id, outcome, None)?;
                        return Ok(outcome);
                    }
                    Err(parse_err) => {
                        let err = HarnessError::new(
                            ErrorCode::InvalidInput,
                            parse_err.expected,
                            format!(
                                "answerer returned invalid approval outcome {raw:?} for request `{id}` (normalized to unavailable in audit log)"
                            ),
                            "harness-caps::approval::ApprovalService::request (upstream: packages/interaction/user-approval/src/index.ts:320)",
                            "return a closed ApprovalOutcome (allowed-once | rejected | cancelled | unavailable)",
                        );
                        self.record_decided(&id, ApprovalOutcome::Unavailable, Some(&err))?;
                        return Err(ApprovalRequestError::AnswererFailed { id, error: err });
                    }
                },
                Err(answerer_err) => {
                    self.record_decided(&id, ApprovalOutcome::Unavailable, Some(&answerer_err))?;
                    return Err(ApprovalRequestError::AnswererFailed {
                        id,
                        error: answerer_err,
                    });
                }
            }
        }

        // No answerer claimed the request -> fail closed (`Unavailable`).
        self.record_decided(&id, ApprovalOutcome::Unavailable, None)?;
        Ok(ApprovalOutcome::Unavailable)
    }

    fn record_decided(
        &self,
        id: &ApprovalRequestId,
        outcome: ApprovalOutcome,
        primary_err: Option<&HarnessError>,
    ) -> Result<(), ApprovalRequestError> {
        self.sink
            .record(&ApprovalAuditEvent::Decided {
                id: id.clone(),
                outcome,
            })
            .map_err(|mut sink_err| {
                if let Some(primary) = primary_err {
                    sink_err.found = format!(
                        "{} [while recording decided({}) for `{id}` after answerer error: {primary}]",
                        sink_err.found, outcome
                    );
                }
                ApprovalRequestError::AuditSinkFailed(sink_err)
            })
    }

    fn next_request_id(&self) -> ApprovalRequestId {
        let seq = self.next_request_seq.fetch_add(1, Ordering::SeqCst);
        ApprovalRequestId::new(format!("approval-req-{seq}")).expect("non-empty request id")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_outcome_fails_closed_except_allowed_once() {
        assert!(ApprovalOutcome::AllowedOnce.is_granted());
        assert!(!ApprovalOutcome::Rejected.is_granted());
        assert!(!ApprovalOutcome::Cancelled.is_granted());
        assert!(!ApprovalOutcome::Unavailable.is_granted());

        for outcome in [
            ApprovalOutcome::AllowedOnce,
            ApprovalOutcome::Rejected,
            ApprovalOutcome::Cancelled,
            ApprovalOutcome::Unavailable,
        ] {
            assert_eq!(outcome.as_str().parse::<ApprovalOutcome>().unwrap(), outcome);
        }
        assert_eq!(
            "bogus".parse::<ApprovalOutcome>().unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn approval_policy_round_trips_and_defaults_to_ask() {
        assert_eq!(ApprovalPolicy::default(), ApprovalPolicy::Ask);
        assert_eq!("ask".parse::<ApprovalPolicy>().unwrap(), ApprovalPolicy::Ask);
        assert_eq!("never".parse::<ApprovalPolicy>().unwrap(), ApprovalPolicy::Never);
        assert_eq!(
            "always".parse::<ApprovalPolicy>().unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn no_answerer_fails_closed_unavailable_and_pairs_deterministic_request_ids() {
        let sink = Arc::new(MemoryApprovalSink::new());
        let svc = ApprovalService::new(Arc::clone(&sink) as Arc<dyn ApprovalLogSink>);

        let req1 = ApprovalRequest::new("write_file")
            .with_call_id(ToolCallId::new("call-1").unwrap())
            .with_reason("needs Fs");
        let req2 = ApprovalRequest::new("exec_cmd");

        let o1 = svc.request(&req1).unwrap();
        let o2 = svc.request(&req2).unwrap();
        assert_eq!(o1, ApprovalOutcome::Unavailable);
        assert_eq!(o2, ApprovalOutcome::Unavailable);
        assert!(!o1.is_granted());

        let events = sink.events();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].event_type(), "approval/asked");
        assert_eq!(events[1].event_type(), "approval/decided");
        assert_eq!(events[0].id().as_str(), "approval-req-1");
        assert_eq!(events[1].id().as_str(), "approval-req-1");
        assert_eq!(events[2].id().as_str(), "approval-req-2");
        assert_eq!(events[3].id().as_str(), "approval-req-2");
        assert!(matches!(
            &events[1],
            ApprovalAuditEvent::Decided {
                outcome: ApprovalOutcome::Unavailable,
                ..
            }
        ));
    }

    #[test]
    fn answerer_chain_covers_all_four_outcomes_delegation_and_never_policy() {
        let sink = Arc::new(MemoryApprovalSink::new());
        let svc = ApprovalService::new(Arc::clone(&sink) as Arc<dyn ApprovalLogSink>);

        // First answerer delegates for everything except "cancel_tool".
        svc.add_answerer(Arc::new(FnApprovalAnswerer::new(|req| {
            if req.tool_name == "cancel_tool" {
                Ok(AnswererReply::Outcome(ApprovalOutcome::Cancelled))
            } else {
                Ok(AnswererReply::Delegate)
            }
        })));
        // Second answerer decides allow/reject/unavailable.
        svc.add_answerer(Arc::new(FnApprovalAnswerer::new(|req| {
            match req.tool_name.as_str() {
                "allow_tool" => Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
                "reject_tool" => Ok(AnswererReply::Outcome(ApprovalOutcome::Rejected)),
                "unavail_tool" => Ok(AnswererReply::RawOutcome("unavailable".to_owned())),
                _ => Ok(AnswererReply::Delegate),
            }
        })));

        assert_eq!(
            svc.request(&ApprovalRequest::new("allow_tool")).unwrap(),
            ApprovalOutcome::AllowedOnce
        );
        assert_eq!(
            svc.request(&ApprovalRequest::new("reject_tool")).unwrap(),
            ApprovalOutcome::Rejected
        );
        assert_eq!(
            svc.request(&ApprovalRequest::new("cancel_tool")).unwrap(),
            ApprovalOutcome::Cancelled
        );
        assert_eq!(
            svc.request(&ApprovalRequest::new("unavail_tool")).unwrap(),
            ApprovalOutcome::Unavailable
        );

        // Policy Never overrides answerers and rejects deterministically.
        svc.set_policy(ApprovalPolicy::Never);
        assert_eq!(
            svc.request(&ApprovalRequest::new("allow_tool")).unwrap(),
            ApprovalOutcome::Rejected
        );

        // Exactly 5 requests => 10 events, strictly alternating asked/decided with matching IDs.
        let events = sink.events();
        assert_eq!(events.len(), 10);
        for (idx, pair) in events.chunks_exact(2).enumerate() {
            let expected_id = format!("approval-req-{}", idx + 1);
            assert_eq!(pair[0].event_type(), "approval/asked");
            assert_eq!(pair[1].event_type(), "approval/decided");
            assert_eq!(pair[0].id().as_str(), expected_id);
            assert_eq!(pair[1].id().as_str(), expected_id);
        }
    }

    #[test]
    fn throwing_or_invalid_answerer_returns_structured_error_and_still_records_decided_unavailable() {
        let sink = Arc::new(MemoryApprovalSink::new());
        let svc = ApprovalService::new(Arc::clone(&sink) as Arc<dyn ApprovalLogSink>);

        // 1. Answerer returning Err(HarnessError).
        let h1 = svc.add_answerer(Arc::new(FnApprovalAnswerer::new(|_| {
            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "answerer response",
                "simulated answerer crash",
                "test::answerer",
                "fix answerer",
            ))
        })));
        let err1 = svc.request(&ApprovalRequest::new("tool_a")).unwrap_err();
        assert_eq!(err1.code, ErrorCode::EffectFailed);
        assert!(svc.remove_answerer(h1));

        // 2. Answerer returning non-vocabulary RawOutcome string.
        svc.add_answerer(Arc::new(FnApprovalAnswerer::new(|_| {
            Ok(AnswererReply::RawOutcome("allow-forever".to_owned()))
        })));
        let err2 = svc.request(&ApprovalRequest::new("tool_b")).unwrap_err();
        assert_eq!(err2.code, ErrorCode::InvalidInput);
        assert!(err2.found.contains("allow-forever"));

        // Both failed requests MUST still have paired Asked + Decided(Unavailable) audit events!
        let events = sink.events();
        assert_eq!(events.len(), 4);
        for pair in events.chunks_exact(2) {
            assert_eq!(pair[0].id(), pair[1].id());
            assert!(matches!(pair[0], ApprovalAuditEvent::Asked { .. }));
            assert!(matches!(
                pair[1],
                ApprovalAuditEvent::Decided {
                    outcome: ApprovalOutcome::Unavailable,
                    ..
                }
            ));
        }
    }

    #[test]
    fn failing_approval_sink_aborts_fail_closed_with_audit_sink_error() {
        let bad_sink = Arc::new(FnApprovalSink::new(|_| {
            Err(HarnessError::new(
                ErrorCode::CapabilityDenied,
                "audit log writable",
                "log FsCap denied",
                "test::sink",
                "grant FsCap to log",
            ))
        }));
        let svc = ApprovalService::new(bad_sink).with_answerer(Arc::new(FnApprovalAnswerer::new(
            |_| Ok(AnswererReply::Outcome(ApprovalOutcome::AllowedOnce)),
        )));
        let err = svc
            .request_classified(&ApprovalRequest::new("tool_x"))
            .unwrap_err();
        assert!(matches!(err, ApprovalRequestError::AuditSinkFailed(e) if e.code == ErrorCode::CapabilityDenied));
    }
}
