//! Blood-aligned `Cap` table, `Grant` declarations, and deny-by-default `CapabilityGate`.
//!
//! Provenance:
//! - Blood: `upstream/blood-guide/packages.txt:15-19,28-30` (10 host capability tags:
//!   `.Fs .Net .Process .Env .Stdio .Tty .Clock .Random .Db .Scheduler` and `Grant { via, caps }`).
//! - DSH: `upstream/dsh/packages/interaction/user-approval/src/index.ts` (fail-closed authorization).
//! - Own design (`own-design`): Runtime `CapabilityGate` defaulting to `caps = []` (Invariant #2)
//!   and returning structured `HarnessError { code: ErrorCode::CapabilityDenied, .. }`.

use std::collections::BTreeSet;
use std::fmt;

use harness_types::{ErrorCode, HarnessError};

/// Host capability taxonomy aligned 1:1 with Blood's `package.blood` `caps` table.
///
/// Reference: `upstream/blood-guide/packages.txt:28`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cap {
    /// Filesystem access (`.Fs`).
    Fs,
    /// Network access (`.Net`).
    Net,
    /// Subprocess spawning / execution (`.Process`).
    Process,
    /// Process environment variables / args (`.Env`).
    Env,
    /// Standard input/output/error streams (`.Stdio`).
    Stdio,
    /// Terminal / TTY control (`.Tty`).
    Tty,
    /// Wall / system clock access (`.Clock`).
    Clock,
    /// Randomness source (`.Random`).
    Random,
    /// Database storage access (`.Db`).
    Db,
    /// Task / timer scheduler access (`.Scheduler`).
    Scheduler,
}

impl Cap {
    /// All ten canonical Blood capabilities in declaration order.
    pub const ALL: [Cap; 10] = [
        Self::Fs,
        Self::Net,
        Self::Process,
        Self::Env,
        Self::Stdio,
        Self::Tty,
        Self::Clock,
        Self::Random,
        Self::Db,
        Self::Scheduler,
    ];

    /// Canonical dotted capability label matching Blood (`".Fs"`, `".Net"`, ...).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fs => "Fs",
            Self::Net => "Net",
            Self::Process => "Process",
            Self::Env => "Env",
            Self::Stdio => "Stdio",
            Self::Tty => "Tty",
            Self::Clock => "Clock",
            Self::Random => "Random",
            Self::Db => "Db",
            Self::Scheduler => "Scheduler",
        }
    }
}

impl fmt::Display for Cap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit capability grant mirroring Blood's `Grant { via: [...], caps: [...] }`.
///
/// Reference: `upstream/blood-guide/packages.txt:15-19,30`.
/// Default value carries `caps = []` (deny-all).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Grant {
    /// Delegation chain naming how a transitive dependency/plugin received these caps
    /// (empty for a direct grant).
    pub via: Vec<String>,
    /// Explicitly approved capabilities (`[]` by default).
    pub caps: Vec<Cap>,
}

impl Grant {
    /// Construct an empty grant (`via = []`, `caps = []`), denying all capabilities.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a grant with an explicit delegation chain `via` and approved `caps`.
    pub fn new(via: Vec<String>, caps: impl IntoIterator<Item = Cap>) -> Self {
        let dedup: BTreeSet<Cap> = caps.into_iter().collect();
        Self {
            via,
            caps: dedup.into_iter().collect(),
        }
    }

    /// Construct a direct grant (`via = []`) for the specified capabilities.
    pub fn direct(caps: impl IntoIterator<Item = Cap>) -> Self {
        Self::new(Vec::new(), caps)
    }

    /// Returns whether this grant explicitly authorizes `cap`.
    pub fn contains(&self, cap: Cap) -> bool {
        self.caps.contains(&cap)
    }
}

/// Deny-by-default runtime capability gate (Invariant #2).
///
/// Starts with `caps = []` unless explicitly populated with approved [`Grant`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGate {
    subject: String,
    granted: BTreeSet<Cap>,
    grants: Vec<Grant>,
}

impl Default for CapabilityGate {
    fn default() -> Self {
        Self::deny_all("anonymous")
    }
}

impl CapabilityGate {
    /// Create a gate with `caps = []` (all capabilities denied).
    pub fn deny_all(subject: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            granted: BTreeSet::new(),
            grants: Vec::new(),
        }
    }

    /// Create a gate initialized from explicitly approved [`Grant`] entries.
    pub fn from_grants(
        subject: impl Into<String>,
        grants: impl IntoIterator<Item = Grant>,
    ) -> Self {
        let mut gate = Self::deny_all(subject);
        for grant in grants {
            gate.grant(grant);
        }
        gate
    }

    /// Record an explicitly approved [`Grant`].
    pub fn grant(&mut self, grant: Grant) {
        for &cap in &grant.caps {
            self.granted.insert(cap);
        }
        self.grants.push(grant);
    }

    /// Returns `true` if `cap` is currently authorized by at least one grant.
    pub fn has(&self, cap: Cap) -> bool {
        self.granted.contains(&cap)
    }

    /// Returns the subject identifier associated with this gate.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns all currently granted capabilities in canonical sorted order.
    pub fn granted_caps(&self) -> Vec<Cap> {
        self.granted.iter().copied().collect()
    }

    /// Inspect the underlying approved [`Grant`] records.
    pub fn grants(&self) -> &[Grant] {
        &self.grants
    }

    /// Enforce capability authorization, returning a structured [`HarnessError`]
    /// with [`ErrorCode::CapabilityDenied`] when `cap` is not granted.
    pub fn check(&self, cap: Cap) -> Result<(), HarnessError> {
        if self.granted.contains(&cap) {
            return Ok(());
        }
        let granted_list: Vec<&str> = self.granted.iter().map(|c| c.as_str()).collect();
        Err(HarnessError::new(
            ErrorCode::CapabilityDenied,
            format!("capability `{cap}` granted to subject `{}`", self.subject),
            format!("capability `{cap}` denied (granted caps: {granted_list:?})"),
            "harness-caps::gate::CapabilityGate::check",
            format!(
                "declare Cap::{cap} in the capability manifest and approve an explicit Grant for `{}`",
                self.subject
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_gate_denies_all_ten_blood_capabilities() {
        let gate = CapabilityGate::default();
        assert!(gate.granted_caps().is_empty());
        for cap in Cap::ALL {
            assert!(!gate.has(cap));
            let err = gate.check(cap).unwrap_err();
            assert_eq!(err.code, ErrorCode::CapabilityDenied);
            assert!(err.expected.contains(cap.as_str()));
            assert!(err.fix_hint.contains(cap.as_str()));
        }
    }

    #[test]
    fn explicit_grant_allows_only_declared_capabilities() {
        let mut gate = CapabilityGate::deny_all("plugin-reader");
        gate.grant(Grant::new(
            vec!["http".into(), "tls".into()],
            [Cap::Fs, Cap::Clock],
        ));

        assert!(gate.check(Cap::Fs).is_ok());
        assert!(gate.check(Cap::Clock).is_ok());
        assert_eq!(gate.grants().len(), 1);
        assert_eq!(gate.grants()[0].via, vec!["http", "tls"]);

        for denied in [
            Cap::Net,
            Cap::Process,
            Cap::Env,
            Cap::Stdio,
            Cap::Tty,
            Cap::Random,
            Cap::Db,
            Cap::Scheduler,
        ] {
            let err = gate.check(denied).unwrap_err();
            assert_eq!(err.code, ErrorCode::CapabilityDenied);
        }
    }

    #[test]
    fn grant_default_is_empty() {
        let grant = Grant::default();
        assert!(grant.via.is_empty());
        assert!(grant.caps.is_empty());
        assert!(!grant.contains(Cap::Fs));
    }
}
