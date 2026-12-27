//! Approval policy and closed approval outcome vocabulary ported from DSH `user-approval`.
//!
//! Provenance:
//! - DSH: `upstream/dsh/packages/interaction/user-approval/src/index.ts:57-73` (`ApprovalPolicy`)
//! - DSH: `upstream/dsh/packages/interaction/user-approval/src/types.ts:28-33` (`ApprovalOutcome`)
//! - Blood: `upstream/blood-guide/style.txt:36-46` (closed enum for discrete states)

use std::fmt;
use std::str::FromStr;

use harness_types::{ErrorCode, HarnessError};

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
}
