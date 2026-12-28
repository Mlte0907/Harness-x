//! Settlement deadline helpers matching DSH `deadline.ts` (`MCP_TIMEOUT` semantics).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/mcp/mcp-client/src/deadline.ts:15-31` (`withDeadline`: clamps
//!     `remainingMs` with `Math.max(1, remainingMs)` and rejects with `MCP_TIMEOUT`).
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `AGENTS.md` §6 (structured `MCP_TIMEOUT` error carrying expected/found/location/fix_hint).
//! - **Own design (`own-design`)**:
//!   - Pure-`std` synchronous monotonic [`Deadline`] built over `std::time::Instant` to bound
//!     stdio frame reads, startup handshake budgets, and child teardown budgets.

use std::time::{Duration, Instant};

use crate::error::{McpError, McpLocalErrorCode};

/// Minimum deadline budget in milliseconds (`Math.max(1, remainingMs)` in
/// `upstream/dsh/packages/mcp/mcp-client/src/deadline.ts:19`).
pub const MIN_DEADLINE_MS: u64 = 1;

/// Clamp a millisecond timeout budget to at least `1` ms, matching DSH `withDeadline`
/// (`upstream/dsh/packages/mcp/mcp-client/src/deadline.ts:19`).
pub const fn clamp_deadline_ms(remaining_ms: u64) -> u64 {
    if remaining_ms < MIN_DEADLINE_MS {
        MIN_DEADLINE_MS
    } else {
        remaining_ms
    }
}

/// Monotonic wall-clock settlement deadline for one MCP operation or shutdown budget.
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    started_at: Instant,
    expires_at: Instant,
    budget_ms: u64,
}

impl Deadline {
    /// Start a new deadline expiring after `clamp_deadline_ms(timeout_ms)` milliseconds.
    pub fn from_timeout_ms(timeout_ms: u64) -> Self {
        let clamped = clamp_deadline_ms(timeout_ms);
        let started_at = Instant::now();
        let expires_at = started_at + Duration::from_millis(clamped);
        Self {
            started_at,
            expires_at,
            budget_ms: clamped,
        }
    }

    /// Configured clamped budget in milliseconds (always `>= 1`).
    pub const fn budget_ms(&self) -> u64 {
        self.budget_ms
    }

    /// Remaining duration before expiration, or `None` once expired.
    pub fn remaining(&self) -> Option<Duration> {
        let now = Instant::now();
        if now >= self.expires_at {
            None
        } else {
            Some(self.expires_at.saturating_duration_since(now))
        }
    }

    /// Remaining duration in milliseconds clamped to at least 1 ms while still open, or `0` if expired.
    pub fn remaining_ms_clamped(&self) -> u64 {
        match self.remaining() {
            None => 0,
            Some(dur) => {
                let ms = dur.as_millis().min(u128::from(u64::MAX)) as u64;
                clamp_deadline_ms(ms)
            }
        }
    }

    /// Whether the deadline has elapsed.
    pub fn is_expired(&self) -> bool {
        Instant::now() >= self.expires_at
    }

    /// Elapsed milliseconds since this deadline was constructed.
    pub fn elapsed_ms(&self) -> u64 {
        self.started_at
            .elapsed()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    }

    /// Construct a structured `MCP_TIMEOUT` [`McpError`] for `operation`.
    pub fn timeout_error(&self, operation: &str, location: &'static str) -> McpError {
        McpError::local(
            McpLocalErrorCode::McpTimeout,
            format!("`{operation}` settles within {} ms", self.budget_ms),
            format!("timed out after {} ms", self.elapsed_ms()),
            location,
            "increase the configured timeout or verify the MCP server responds to stdio requests",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn clamp_deadline_enforces_at_least_one_millisecond() {
        assert_eq!(clamp_deadline_ms(0), 1);
        assert_eq!(clamp_deadline_ms(1), 1);
        assert_eq!(clamp_deadline_ms(250), 250);
    }

    #[test]
    fn deadline_expires_and_builds_structured_mcp_timeout_error() {
        let dl = Deadline::from_timeout_ms(0);
        assert_eq!(dl.budget_ms(), 1);
        thread::sleep(Duration::from_millis(5));
        assert!(dl.is_expired());
        assert_eq!(dl.remaining(), None);
        assert_eq!(dl.remaining_ms_clamped(), 0);

        let err = dl.timeout_error("tools/call", "harness-mcp::deadline::tests");
        assert_eq!(err.mcp_code(), "MCP_TIMEOUT");
        assert!(err.expected.contains("tools/call"));
        assert!(err.expected.contains("1 ms"));
    }
}
