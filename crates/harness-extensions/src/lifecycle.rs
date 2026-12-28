//! Pure run-attempt lifecycle state machine and Host startup helpers
//! (`upstream/dsh/packages/extensions/cordis-host-runner/src/lifecycle.ts:1-57`,
//! `types.ts:110-165`, and pure attempt transition logic from `index.ts:294-334,850-1248`).

use crate::error::ExtensionsError;
use crate::types::{
    ApprovalRequestId, CordisDynamicPackageId, CordisDynamicPluginId, CordisDynamicPluginRunId,
    CordisDynamicRunMode, CordisHalfState, CordisRunDiagnostic, CordisRunStatus, DiagnosticPhase,
    DynamicCordisRunAttempt, HalfStatus,
};

/// Maximum number of missing service names tracked per half (`own-design` DoS cap).
pub const MAX_WAITING_SERVICES: usize = 256;

/// Return the services declared in `inject` that are not currently available, preserving exact
/// declaration order (`lifecycle.ts:54-56`).
pub fn missing_services<F>(inject: &[String], available: F) -> Vec<String>
where
    F: Fn(&str) -> bool,
{
    inject
        .iter()
        .filter(|service| !available(service.as_str()))
        .cloned()
        .collect()
}

/// Augment an `"already registered"` Host startup failure message with the upstream replace
/// recipe (`lifecycle.ts:35-40`). Non-matching messages are returned verbatim.
pub fn augment_already_registered_error(message: &str) -> String {
    if message.contains("already registered") {
        format!(
            "{message} — to REPLACE something an earlier dynamic package registered, first stop that package through its runner or the Cordis panel before running the new version."
        )
    } else {
        message.to_owned()
    }
}

/// Pure fail-closed state machine governing one [`DynamicCordisRunAttempt`]
/// (`types.ts:110-165`, `index.ts:294-334,850-1248`, `own-design` explicit transition table).
///
/// Enforces Blood Invariant #2: an attempt starting in [`CordisRunStatus::AwaitingApproval`]
/// CANNOT transition to [`CordisRunStatus::Running`] directly — it must pass through
/// [`Self::approve`] first, then host/client start completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunAttemptMachine {
    plugin_id: CordisDynamicPluginId,
    has_host: bool,
    has_client: bool,
    attempt: DynamicCordisRunAttempt,
}

impl RunAttemptMachine {
    /// Start a new activation attempt in the exact initial state mandated by its halves and
    /// approval requirement (`index.ts:299-334,1222-1237`).
    ///
    /// - Rejects packages with neither host nor client half.
    /// - Rejects `requires_approval == true` for host-only packages (host-only never requires
    ///   client approval).
    /// - Requires `approval_request_id` when `requires_approval == true`.
    /// - Initial status:
    ///   - `requires_approval == true` -> `AwaitingApproval`
    ///   - `requires_approval == false && has_host` -> `StartingHost`
    ///   - `requires_approval == false && !has_host && has_client` -> `ClientPending`
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        plugin_id: CordisDynamicPluginId,
        package_id: CordisDynamicPackageId,
        plugin_run_id: CordisDynamicPluginRunId,
        mode: CordisDynamicRunMode,
        has_host: bool,
        has_client: bool,
        requires_approval: bool,
        approval_request_id: Option<ApprovalRequestId>,
    ) -> Result<Self, ExtensionsError> {
        let location =
            "harness-extensions::lifecycle::RunAttemptMachine::start (upstream: index.ts:299-334)";
        if !has_host && !has_client {
            return Err(ExtensionsError::new(
                "EXT_INVALID_ATTEMPT",
                "at least one of has_host or has_client",
                "neither host nor client half present",
                location,
                "define at least one code half before starting an attempt",
            ));
        }
        if requires_approval && !has_client {
            return Err(ExtensionsError::new(
                "EXT_INVALID_ATTEMPT",
                "requires_approval = false for host-only packages",
                "requires_approval = true with has_client = false",
                location,
                "host-only packages never require client approval",
            ));
        }
        if requires_approval && approval_request_id.is_none() {
            return Err(ExtensionsError::new(
                "EXT_MISSING_APPROVAL_ID",
                "Some(ApprovalRequestId) when requires_approval is true",
                "None",
                location,
                "mint and pass an ApprovalRequestId when starting an approval-gated run",
            ));
        }

        let status = if requires_approval {
            CordisRunStatus::AwaitingApproval
        } else if has_host {
            CordisRunStatus::StartingHost
        } else {
            CordisRunStatus::ClientPending
        };

        let host = if has_host {
            CordisHalfState::pending()
        } else {
            CordisHalfState::absent()
        };
        let client = if has_client {
            CordisHalfState::pending()
        } else {
            CordisHalfState::absent()
        };

        let attempt = DynamicCordisRunAttempt {
            plugin_run_id,
            package_id,
            mode,
            status,
            approval_request_id,
            requires_approval: if has_client {
                Some(requires_approval)
            } else {
                None
            },
            host,
            client,
            error: None,
        };

        Ok(Self {
            plugin_id,
            has_host,
            has_client,
            attempt,
        })
    }

    /// Current attempt status.
    pub const fn status(&self) -> CordisRunStatus {
        self.attempt.status
    }

    /// Whether the attempt has reached a terminal state (`Rejected | Failed | Cancelled | Stopped`).
    pub const fn is_terminal(&self) -> bool {
        self.attempt.status.is_terminal()
    }

    /// Borrow the underlying [`DynamicCordisRunAttempt`].
    pub const fn attempt(&self) -> &DynamicCordisRunAttempt {
        &self.attempt
    }

    /// Consume the state machine and return the final [`DynamicCordisRunAttempt`].
    pub fn into_attempt(self) -> DynamicCordisRunAttempt {
        self.attempt
    }

    /// Approve a pending attempt (`AwaitingApproval -> StartingHost | ClientPending`).
    ///
    /// NEVER transitions directly to `Running` (Invariant #2).
    pub fn approve(&mut self) -> Result<CordisRunStatus, ExtensionsError> {
        let location =
            "harness-extensions::lifecycle::RunAttemptMachine::approve (upstream: index.ts:375-395)";
        if self.attempt.status != CordisRunStatus::AwaitingApproval {
            return Err(illegal_transition(
                self.attempt.status,
                "approve",
                "awaiting-approval",
                location,
            ));
        }
        let next = if self.has_host {
            CordisRunStatus::StartingHost
        } else {
            CordisRunStatus::ClientPending
        };
        self.attempt.status = next;
        self.attempt.requires_approval = Some(false);
        Ok(next)
    }

    /// Reject a pending approval (`AwaitingApproval -> Rejected`, `index.ts:949-955`).
    pub fn reject(&mut self, message: impl Into<String>) -> Result<(), ExtensionsError> {
        let location =
            "harness-extensions::lifecycle::RunAttemptMachine::reject (upstream: index.ts:949-955)";
        if self.attempt.status != CordisRunStatus::AwaitingApproval {
            return Err(illegal_transition(
                self.attempt.status,
                "reject",
                "awaiting-approval",
                location,
            ));
        }
        let msg = message.into();
        self.attempt.status = CordisRunStatus::Rejected;
        self.attempt.error = Some(self.build_diagnostic(DiagnosticPhase::Approval, msg, None));
        if self.has_client {
            self.attempt.client = CordisHalfState::stopped();
        }
        Ok(())
    }

    /// Complete Host-half startup (`StartingHost -> ClientPending | Running | Waiting`,
    /// `index.ts:888-898`).
    pub fn complete_host_start(
        &mut self,
        host_waiting_for: Vec<String>,
    ) -> Result<CordisRunStatus, ExtensionsError> {
        let location = "harness-extensions::lifecycle::RunAttemptMachine::complete_host_start (upstream: index.ts:888-898)";
        if self.attempt.status != CordisRunStatus::StartingHost || !self.has_host {
            return Err(illegal_transition(
                self.attempt.status,
                "complete_host_start",
                "starting-host (with host half)",
                location,
            ));
        }
        check_waiting_cap(&host_waiting_for, location)?;
        let host_waiting = !host_waiting_for.is_empty();
        self.attempt.host = CordisHalfState::active(host_waiting_for);
        if self.has_client {
            self.attempt.status = CordisRunStatus::ClientPending;
            self.attempt.client = CordisHalfState::pending();
        } else {
            self.attempt.status = if host_waiting {
                CordisRunStatus::Waiting
            } else {
                CordisRunStatus::Running
            };
            self.attempt.approval_request_id = None;
            self.attempt.requires_approval = None;
            self.attempt.error = None;
        }
        Ok(self.attempt.status)
    }

    /// Complete Client-half startup (`ClientPending -> Running | Waiting`, `index.ts:980-1005`).
    pub fn complete_client_start(
        &mut self,
        client_waiting_for: Vec<String>,
    ) -> Result<CordisRunStatus, ExtensionsError> {
        let location = "harness-extensions::lifecycle::RunAttemptMachine::complete_client_start (upstream: index.ts:980-1005)";
        if self.attempt.status != CordisRunStatus::ClientPending || !self.has_client {
            return Err(illegal_transition(
                self.attempt.status,
                "complete_client_start",
                "client-pending (with client half)",
                location,
            ));
        }
        check_waiting_cap(&client_waiting_for, location)?;
        self.attempt.client = CordisHalfState::active(client_waiting_for);
        let any_waiting = self.attempt.host.status == HalfStatus::Waiting
            || self.attempt.client.status == HalfStatus::Waiting;
        self.attempt.status = if any_waiting {
            CordisRunStatus::Waiting
        } else {
            CordisRunStatus::Running
        };
        self.attempt.approval_request_id = None;
        self.attempt.requires_approval = None;
        self.attempt.error = None;
        Ok(self.attempt.status)
    }

    /// Update waiting services on an active attempt (`Running <-> Waiting`).
    ///
    /// Rejects updates to absent halves and rejects non-active statuses fail-closed.
    pub fn update_waiting(
        &mut self,
        host_waiting_for: Option<Vec<String>>,
        client_waiting_for: Option<Vec<String>>,
    ) -> Result<CordisRunStatus, ExtensionsError> {
        let location = "harness-extensions::lifecycle::RunAttemptMachine::update_waiting (upstream: types.ts:110-129)";
        if !matches!(
            self.attempt.status,
            CordisRunStatus::Running | CordisRunStatus::Waiting
        ) {
            return Err(illegal_transition(
                self.attempt.status,
                "update_waiting",
                "running or waiting",
                location,
            ));
        }
        if let Some(ref host_w) = host_waiting_for {
            if !self.has_host {
                return Err(ExtensionsError::new(
                    "EXT_ABSENT_HALF",
                    "None for absent host half",
                    "Some(host_waiting_for) on client-only attempt",
                    location,
                    "pass None for host_waiting_for when the package has no host half",
                ));
            }
            check_waiting_cap(host_w, location)?;
        }
        if let Some(ref client_w) = client_waiting_for {
            if !self.has_client {
                return Err(ExtensionsError::new(
                    "EXT_ABSENT_HALF",
                    "None for absent client half",
                    "Some(client_waiting_for) on host-only attempt",
                    location,
                    "pass None for client_waiting_for when the package has no client half",
                ));
            }
            check_waiting_cap(client_w, location)?;
        }
        if let Some(host_w) = host_waiting_for {
            self.attempt.host = CordisHalfState::active(host_w);
        }
        if let Some(client_w) = client_waiting_for {
            self.attempt.client = CordisHalfState::active(client_w);
        }
        let any_waiting = self.attempt.host.status == HalfStatus::Waiting
            || self.attempt.client.status == HalfStatus::Waiting;
        self.attempt.status = if any_waiting {
            CordisRunStatus::Waiting
        } else {
            CordisRunStatus::Running
        };
        Ok(self.attempt.status)
    }

    /// Record a structured failure on a non-terminal attempt (`index.ts:1239-1248`).
    pub fn fail(
        &mut self,
        phase: DiagnosticPhase,
        message: impl Into<String>,
        stack: Option<String>,
    ) -> Result<(), ExtensionsError> {
        let location =
            "harness-extensions::lifecycle::RunAttemptMachine::fail (upstream: index.ts:1239-1248)";
        if self.is_terminal() {
            return Err(illegal_transition(
                self.attempt.status,
                "fail",
                "non-terminal status",
                location,
            ));
        }
        if phase.is_host() && !self.has_host {
            return Err(ExtensionsError::new(
                "EXT_PHASE_HALF_MISMATCH",
                "host phase only on host-bearing attempt",
                format!("phase \"{phase}\" with absent host half"),
                location,
                "use a client or approval diagnostic phase for client-only attempts",
            ));
        }
        if phase.is_client() && !self.has_client {
            return Err(ExtensionsError::new(
                "EXT_PHASE_HALF_MISMATCH",
                "client phase only on client-bearing attempt",
                format!("phase \"{phase}\" with absent client half"),
                location,
                "use a host diagnostic phase for host-only attempts",
            ));
        }
        if self.attempt.status == CordisRunStatus::AwaitingApproval
            && phase != DiagnosticPhase::Approval
        {
            return Err(illegal_transition(
                self.attempt.status,
                "fail(non-approval phase)",
                "approved/started attempt before host or client failure",
                location,
            ));
        }

        let msg = message.into();
        self.attempt.status = CordisRunStatus::Failed;
        self.attempt.error = Some(self.build_diagnostic(phase, msg.clone(), stack));
        if phase.is_host() {
            self.attempt.host = CordisHalfState::failed(msg, Vec::new());
        } else if phase == DiagnosticPhase::ClientRender {
            let waiting = self.attempt.client.waiting_for.clone();
            self.attempt.client = CordisHalfState::failed(msg, waiting);
        } else if phase.is_client() {
            self.attempt.client = CordisHalfState::failed(msg, Vec::new());
        }
        Ok(())
    }

    /// Cancel a non-terminal attempt (`index.ts:1205-1219`).
    pub fn cancel(&mut self, message: impl Into<String>) -> Result<(), ExtensionsError> {
        let location = "harness-extensions::lifecycle::RunAttemptMachine::cancel (upstream: index.ts:1205-1219)";
        if self.is_terminal() {
            return Err(illegal_transition(
                self.attempt.status,
                "cancel",
                "non-terminal status",
                location,
            ));
        }
        let msg = message.into();
        let was_awaiting = self.attempt.status == CordisRunStatus::AwaitingApproval;
        self.attempt.status = CordisRunStatus::Cancelled;
        self.attempt.approval_request_id = None;
        self.attempt.requires_approval = None;
        // Only an approval-stage cancellation carries an approval diagnostic
        // (upstream index.ts:1191-1196); cancelling a started attempt must not
        // fabricate an approval-phase failure or overwrite a prior diagnostic.
        if was_awaiting {
            self.attempt.error = Some(self.build_diagnostic(DiagnosticPhase::Approval, msg, None));
        }
        Ok(())
    }

    /// Stop a non-terminal attempt and mark all non-absent halves stopped (`index.ts:467-471`).
    pub fn stop(&mut self) -> Result<(), ExtensionsError> {
        let location =
            "harness-extensions::lifecycle::RunAttemptMachine::stop (upstream: index.ts:467-471)";
        if self.is_terminal() {
            return Err(illegal_transition(
                self.attempt.status,
                "stop",
                "non-terminal status",
                location,
            ));
        }
        self.attempt.status = CordisRunStatus::Stopped;
        self.attempt.approval_request_id = None;
        self.attempt.requires_approval = None;
        if self.has_host {
            self.attempt.host = CordisHalfState::stopped();
        }
        if self.has_client {
            self.attempt.client = CordisHalfState::stopped();
        }
        Ok(())
    }

    fn build_diagnostic(
        &self,
        phase: DiagnosticPhase,
        message: String,
        stack: Option<String>,
    ) -> CordisRunDiagnostic {
        CordisRunDiagnostic {
            phase,
            message,
            stack,
            plugin_id: self.plugin_id.clone(),
            package_id: self.attempt.package_id.clone(),
            plugin_run_id: self.attempt.plugin_run_id.clone(),
        }
    }
}

fn check_waiting_cap(waiting: &[String], location: &'static str) -> Result<(), ExtensionsError> {
    if waiting.len() > MAX_WAITING_SERVICES {
        return Err(ExtensionsError::new(
            "EXT_LIMIT_EXCEEDED",
            format!("waiting_for <= {MAX_WAITING_SERVICES} entries"),
            format!("{} entries", waiting.len()),
            location,
            "limit declared inject services per half",
        ));
    }
    Ok(())
}

fn illegal_transition(
    current: CordisRunStatus,
    action: &str,
    expected: &str,
    location: &'static str,
) -> ExtensionsError {
    ExtensionsError::new(
        "EXT_ILLEGAL_TRANSITION",
        format!("{expected} for action `{action}`"),
        format!("status \"{}\"", current.as_str()),
        location,
        "follow the legal CordisRunStatus transition graph",
    )
}
