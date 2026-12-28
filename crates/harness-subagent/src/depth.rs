//! Delegation-depth accounting and recursion-budget enforcement.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/depth.ts:1-52` (`delegationDepthOf`,
//!     `assertSubagentMaxDepth`)
//!   - `upstream/dsh/packages/subagent/subagent/src/child-agent.ts:39-64` (`SubagentDepthError`,
//!     `resolveChildDepth`)
//!   - `upstream/dsh/packages/subagent/subagent/src/index.ts:214-224` (`resolveMaxDepth`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:21` (checked arithmetic; no silent integer overflow)
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`MaxDepthPolicy`] enum)

use crate::error::{SubagentError, SubagentErrorCode};

/// Default delegation depth cap when no explicit tool limit is configured (`index.ts:169`).
pub const DEFAULT_MAX_DEPTH: u64 = 1;

/// Delegation depth policy on a tool instance (`index.ts:219`, `tool-subagent/src/index.ts:82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MaxDepthPolicy {
    /// Inherit the runtime's configured default `max_depth`.
    #[default]
    HostDefault,
    /// Explicit numeric cap (`0` forbids all delegation).
    Limit(u64),
    /// Provider owns recursion budgeting (out-of-process backend).
    ProviderManaged,
}

/// Resolve effective numeric depth cap against the host default (`index.ts:219-224`).
pub fn resolve_max_depth(configured: MaxDepthPolicy, host_default: u64) -> Option<u64> {
    match configured {
        MaxDepthPolicy::ProviderManaged => None,
        MaxDepthPolicy::Limit(limit) => Some(limit),
        MaxDepthPolicy::HostDefault => Some(host_default),
    }
}

/// Compute an agent's authoritative delegation depth (`depth.ts:29-37`).
///
/// The persisted session header is a monotone floor: runtime `AgentOptions.subagentDepth` may
/// deepen the count, never lower it. Negative runtime values are rejected with `INVALID_DEPTH`.
pub fn delegation_depth_of(
    header_depth: Option<u64>,
    runtime_depth: Option<i64>,
) -> Result<u64, SubagentError> {
    let runtime = match runtime_depth {
        None => 0u64,
        Some(v) if v < 0 => {
            return Err(SubagentError::new(
                SubagentErrorCode::InvalidDepth,
                "non-negative integer subagentDepth",
                format!("negative runtime subagentDepth {v}"),
                "harness-subagent::depth::delegation_depth_of (upstream: packages/subagent/subagent/src/depth.ts:29-37)",
                "supply a non-negative integer delegation depth",
            ));
        }
        Some(v) => v as u64,
    };
    Ok(header_depth.unwrap_or(0).max(runtime))
}

/// Validate a raw optional `maxDepth` integer (`depth.ts:43-52`).
pub fn validate_max_depth(raw: Option<i64>) -> Result<Option<u64>, SubagentError> {
    match raw {
        None => Ok(None),
        Some(v) if v < 0 => Err(SubagentError::new(
            SubagentErrorCode::InvalidDepth,
            "non-negative integer maxDepth",
            format!("negative maxDepth {v}"),
            "harness-subagent::depth::validate_max_depth (upstream: packages/subagent/subagent/src/depth.ts:43-52)",
            "set maxDepth to a non-negative integer (0 forbids delegation)",
        )),
        Some(v) => Ok(Some(v as u64)),
    }
}

/// Compute the child's delegation depth and enforce an optional absolute cap (`child-agent.ts:55-64`).
pub fn resolve_child_depth(
    parent_header_depth: Option<u64>,
    parent_runtime_depth: Option<i64>,
    max_depth: Option<u64>,
) -> Result<u64, SubagentError> {
    let location =
        "harness-subagent::depth::resolve_child_depth (upstream: packages/subagent/subagent/src/child-agent.ts:55-64)";
    let parent_depth = delegation_depth_of(parent_header_depth, parent_runtime_depth)?;
    let child_depth = parent_depth.checked_add(1).ok_or_else(|| {
        SubagentError::new(
            SubagentErrorCode::InvalidDepth,
            "child depth within u64 range",
            "subagent child depth overflowed u64::MAX",
            location,
            "use a bounded delegation depth",
        )
    })?;
    if let Some(limit) = max_depth {
        if child_depth > limit {
            return Err(SubagentError::depth_exceeded(child_depth, limit, location));
        }
    }
    Ok(child_depth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegation_depth_is_monotone_and_enforces_caps() {
        assert_eq!(delegation_depth_of(None, None).unwrap(), 0);
        // Persisted header acts as monotone floor even if runtime option is 0
        assert_eq!(delegation_depth_of(Some(2), Some(0)).unwrap(), 2);
        // Runtime depth may deepen
        assert_eq!(delegation_depth_of(Some(1), Some(3)).unwrap(), 3);
        // Negative runtime depth fails closed
        assert_eq!(
            delegation_depth_of(None, Some(-1)).unwrap_err().code,
            SubagentErrorCode::InvalidDepth
        );

        // Child depth resolution & cap enforcement
        assert_eq!(resolve_child_depth(Some(0), None, Some(1)).unwrap(), 1);
        assert_eq!(
            resolve_child_depth(Some(1), None, Some(1)).unwrap_err().code,
            SubagentErrorCode::DepthExceeded
        );
        // max_depth = 0 forbids any delegation from root
        assert_eq!(
            resolve_child_depth(None, None, Some(0)).unwrap_err().code,
            SubagentErrorCode::DepthExceeded
        );
        // Overflow rejected cleanly
        assert_eq!(
            resolve_child_depth(Some(u64::MAX), None, None).unwrap_err().code,
            SubagentErrorCode::InvalidDepth
        );

        assert_eq!(resolve_max_depth(MaxDepthPolicy::HostDefault, 2), Some(2));
        assert_eq!(resolve_max_depth(MaxDepthPolicy::Limit(0), 2), Some(0));
        assert_eq!(resolve_max_depth(MaxDepthPolicy::ProviderManaged, 2), None);
    }
}
