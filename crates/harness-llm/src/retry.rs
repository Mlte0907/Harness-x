//! Pure-function LLM retry policy classification and exponential backoff calculation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/llm/llm/src/retry-policy.ts:14-202` (`DEFAULT_MAX_RETRIES`,
//!     `DEFAULT_INITIAL_DELAY_MS`, `DEFAULT_MAX_DELAY_MS`, `DEFAULT_JITTER_RATIO`,
//!     `DEFAULT_RETRYABLE_CODES`, `BackoffConfig`, `RetryPolicyConfig`, `ResolvedRetryPolicy`,
//!     `resolveRetryPolicy`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure computation: zero real sleep, zero ambient RNG,
//!     zero wall clock; caller supplies deterministic `jitter_unit` in `[-1.0, 1.0]`)
//! - **Own design (`own-design`)**:
//!   - Pure `is_retryable()`, `compute_backoff_ms()`, and `decide()` helpers so callers and tests
//!     compute deterministic backoff schedules without sleeping (Invariant #3).

use std::collections::BTreeSet;

use crate::error::{LlmError, LlmFailureCode};

/// Default maximum retry count after the initial request (`retry-policy.ts:14`).
pub const DEFAULT_MAX_RETRIES: u32 = 5;

/// Default initial exponential backoff delay in milliseconds (`retry-policy.ts:15`).
pub const DEFAULT_INITIAL_DELAY_MS: u64 = 500;

/// Default maximum locally scheduled or accepted provider delay in milliseconds (`retry-policy.ts:16`).
pub const DEFAULT_MAX_DELAY_MS: u64 = 10_000;

/// Default symmetric random jitter ratio around 1.0 (`retry-policy.ts:17`).
pub const DEFAULT_JITTER_RATIO: f64 = 0.1;

/// Maximum safe timer delay in milliseconds (32-bit signed max, matching `MAX_TIMER_DELAY_MS`).
pub const MAX_TIMER_DELAY_MS: u64 = 2_147_483_647;

/// Default retryable failure codes (`upstream/dsh/packages/llm/llm/src/retry-policy.ts:18-25`).
pub const DEFAULT_RETRYABLE_CODES: [LlmFailureCode; 6] = [
    LlmFailureCode::EmptyResponse,
    LlmFailureCode::InvalidToolArguments,
    LlmFailureCode::RateLimit,
    LlmFailureCode::Server,
    LlmFailureCode::Timeout,
    LlmFailureCode::Transport,
];

/// Configurable bounded exponential backoff with symmetric jitter (`retry-policy.ts:28-35`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BackoffConfig {
    pub initial_delay_ms: Option<u64>,
    pub max_delay_ms: Option<u64>,
    pub jitter_ratio: Option<f64>,
}

impl Default for BackoffConfig {
    fn default() -> Self {
        Self {
            initial_delay_ms: Some(DEFAULT_INITIAL_DELAY_MS),
            max_delay_ms: Some(DEFAULT_MAX_DELAY_MS),
            jitter_ratio: Some(DEFAULT_JITTER_RATIO),
        }
    }
}

/// Provider-owned retry policy configuration (`retry-policy.ts:38-58`).
#[derive(Debug, Clone, PartialEq)]
pub enum RetryPolicyConfig {
    /// Retry only configured transient failure codes up to `max_retries`.
    Normal {
        max_retries: Option<u32>,
        retryable_codes: Option<Vec<LlmFailureCode>>,
        backoff: Option<BackoffConfig>,
    },
    /// Retry every non-aborted model-request failure until success or cancellation.
    Always { backoff: Option<BackoffConfig> },
}

/// Validated backoff parameters shared by both retry modes (`retry-policy.ts:61-65`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ResolvedRetryBackoff {
    pub initial_delay_ms: u64,
    pub max_delay_ms: u64,
    pub jitter_ratio: f64,
}

impl Default for ResolvedRetryBackoff {
    fn default() -> Self {
        Self {
            initial_delay_ms: DEFAULT_INITIAL_DELAY_MS,
            max_delay_ms: DEFAULT_MAX_DELAY_MS,
            jitter_ratio: DEFAULT_JITTER_RATIO,
        }
    }
}

/// Immutable validated retry policy captured with a provider route (`retry-policy.ts:68-81`).
#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedRetryPolicy {
    Normal {
        max_retries: u32,
        retryable_codes: Vec<LlmFailureCode>,
        backoff: ResolvedRetryBackoff,
    },
    Always {
        backoff: ResolvedRetryBackoff,
    },
}

/// Pure retry decision produced without sleeping (`own-design`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// Caller should retry after waiting `delay_ms` milliseconds on its chosen clock/scheduler.
    Retry { delay_ms: u64 },
    /// Do not retry; surface the error to the caller.
    Stop,
}

fn resolve_backoff(
    config: Option<BackoffConfig>,
    path: &str,
) -> Result<ResolvedRetryBackoff, LlmError> {
    let initial_delay_ms = config
        .and_then(|c| c.initial_delay_ms)
        .unwrap_or(DEFAULT_INITIAL_DELAY_MS);
    let max_delay_ms = config
        .and_then(|c| c.max_delay_ms)
        .unwrap_or(DEFAULT_MAX_DELAY_MS);
    let jitter_ratio = config
        .and_then(|c| c.jitter_ratio)
        .unwrap_or(DEFAULT_JITTER_RATIO);

    if initial_delay_ms == 0 || initial_delay_ms > MAX_TIMER_DELAY_MS {
        return Err(LlmError::new(
            LlmFailureCode::InvalidConfig,
            format!("{path}.initialDelayMs must be in 1..={MAX_TIMER_DELAY_MS}, got {initial_delay_ms}"),
            "harness-llm::retry::resolve_backoff (upstream: packages/llm/llm/src/retry-policy.ts:135)",
            "set initial_delay_ms to a positive value within timer bounds",
        ));
    }
    if max_delay_ms == 0 || max_delay_ms > MAX_TIMER_DELAY_MS {
        return Err(LlmError::new(
            LlmFailureCode::InvalidConfig,
            format!("{path}.maxDelayMs must be in 1..={MAX_TIMER_DELAY_MS}, got {max_delay_ms}"),
            "harness-llm::retry::resolve_backoff (upstream: packages/llm/llm/src/retry-policy.ts:138)",
            "set max_delay_ms to a positive value within timer bounds",
        ));
    }
    if initial_delay_ms > max_delay_ms {
        return Err(LlmError::new(
            LlmFailureCode::InvalidConfig,
            format!("{path}.initialDelayMs ({initial_delay_ms}) must be <= maxDelayMs ({max_delay_ms})"),
            "harness-llm::retry::resolve_backoff (upstream: packages/llm/llm/src/retry-policy.ts:141)",
            "increase max_delay_ms or decrease initial_delay_ms",
        ));
    }
    if !jitter_ratio.is_finite() || !(0.0..=1.0).contains(&jitter_ratio) {
        return Err(LlmError::new(
            LlmFailureCode::InvalidConfig,
            format!("{path}.jitterRatio must be finite and in 0.0..=1.0, got {jitter_ratio}"),
            "harness-llm::retry::resolve_backoff (upstream: packages/llm/llm/src/retry-policy.ts:144)",
            "set jitter_ratio between 0.0 and 1.0",
        ));
    }

    Ok(ResolvedRetryBackoff {
        initial_delay_ms,
        max_delay_ms,
        jitter_ratio,
    })
}

/// Validate and resolve one provider-owned retry policy, mirroring DSH `resolveRetryPolicy`
/// (`upstream/dsh/packages/llm/llm/src/retry-policy.ts:157-202`).
pub fn resolve_retry_policy(
    config: Option<RetryPolicyConfig>,
    path: &str,
) -> Result<ResolvedRetryPolicy, LlmError> {
    let Some(cfg) = config else {
        return Ok(ResolvedRetryPolicy::default_normal());
    };
    match cfg {
        RetryPolicyConfig::Normal {
            max_retries,
            retryable_codes,
            backoff,
        } => {
            let max_retries = max_retries.unwrap_or(DEFAULT_MAX_RETRIES);
            let codes = retryable_codes.unwrap_or_else(|| DEFAULT_RETRYABLE_CODES.to_vec());
            if codes.is_empty() {
                return Err(LlmError::new(
                    LlmFailureCode::InvalidConfig,
                    format!("{path}.retryableCodes must not be empty"),
                    "harness-llm::retry::resolve_retry_policy (upstream: packages/llm/llm/src/retry-policy.ts:176)",
                    "supply at least one retryable failure code or omit retryable_codes to use defaults",
                ));
            }
            let mut seen = BTreeSet::new();
            for &code in &codes {
                if !seen.insert(code) {
                    return Err(LlmError::new(
                        LlmFailureCode::InvalidConfig,
                        format!("{path}.retryableCodes must not contain duplicates ({code})"),
                        "harness-llm::retry::resolve_retry_policy (upstream: packages/llm/llm/src/retry-policy.ts:182)",
                        "remove duplicate entries from retryable_codes",
                    ));
                }
            }
            let backoff = resolve_backoff(backoff, &format!("{path}.backoff"))?;
            Ok(ResolvedRetryPolicy::Normal {
                max_retries,
                retryable_codes: codes,
                backoff,
            })
        }
        RetryPolicyConfig::Always { backoff } => {
            let backoff = resolve_backoff(backoff, &format!("{path}.backoff"))?;
            Ok(ResolvedRetryPolicy::Always { backoff })
        }
    }
}

impl ResolvedRetryPolicy {
    /// Standard default normal retry policy (`retry-policy.ts:162-167`).
    pub fn default_normal() -> Self {
        Self::Normal {
            max_retries: DEFAULT_MAX_RETRIES,
            retryable_codes: DEFAULT_RETRYABLE_CODES.to_vec(),
            backoff: ResolvedRetryBackoff::default(),
        }
    }

    /// Borrow the resolved backoff settings.
    pub const fn backoff(&self) -> ResolvedRetryBackoff {
        match self {
            Self::Normal { backoff, .. } | Self::Always { backoff } => *backoff,
        }
    }

    /// Classify whether `error` is eligible for retry on zero-based `attempt` (0 = first retry
    /// after initial failure).
    ///
    /// `LlmFailureCode::Aborted` is never retried in either mode.
    pub fn is_retryable(&self, error: &LlmError, attempt: u32) -> bool {
        if error.code == LlmFailureCode::Aborted {
            return false;
        }
        match self {
            Self::Normal {
                max_retries,
                retryable_codes,
                ..
            } => attempt < *max_retries && retryable_codes.contains(&error.code),
            Self::Always { .. } => true,
        }
    }

    /// Pure bounded exponential backoff calculation with symmetric jitter (`own-design`, zero sleep).
    ///
    /// - `attempt`: zero-based retry index (`0` -> `initial_delay_ms`, `1` -> `2 * initial_delay_ms`, ...).
    /// - `provider_retry_after_ms`: optional provider hint, capped at `max_delay_ms`.
    /// - `jitter_unit`: deterministic sample in `[-1.0, 1.0]` (`0.0` = no jitter; non-finite -> `0.0`).
    pub fn compute_backoff_ms(
        &self,
        attempt: u32,
        provider_retry_after_ms: Option<u64>,
        jitter_unit: f64,
    ) -> u64 {
        let backoff = self.backoff();
        let shift = attempt.min(62);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let base = backoff
            .initial_delay_ms
            .saturating_mul(factor)
            .min(backoff.max_delay_ms);

        let unit = if jitter_unit.is_finite() {
            jitter_unit.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let multiplier = 1.0 + backoff.jitter_ratio * unit;
        let jittered = ((base as f64) * multiplier).round();
        let local_ms = if !jittered.is_finite() || jittered <= 1.0 {
            1
        } else if jittered >= backoff.max_delay_ms as f64 {
            backoff.max_delay_ms
        } else {
            jittered as u64
        };

        match provider_retry_after_ms {
            Some(hint) if hint > 0 => local_ms.max(hint.min(backoff.max_delay_ms)),
            _ => local_ms,
        }
    }

    /// Combine eligibility classification and pure backoff calculation into one [`RetryDecision`].
    pub fn decide(&self, error: &LlmError, attempt: u32, jitter_unit: f64) -> RetryDecision {
        if !self.is_retryable(error, attempt) {
            return RetryDecision::Stop;
        }
        RetryDecision::Retry {
            delay_ms: self.compute_backoff_ms(attempt, error.provider_retry_after_ms, jitter_unit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(code: LlmFailureCode) -> LlmError {
        LlmError::new(code, "boom", "test::retry", "retry")
    }

    #[test]
    fn normal_policy_classifies_retryable_vs_non_retryable_and_caps_attempts() {
        let policy = resolve_retry_policy(None, "deepseek.retry").unwrap();

        // Default retryable codes succeed for attempts 0..5, stop at 5.
        for code in DEFAULT_RETRYABLE_CODES {
            assert!(policy.is_retryable(&err(code), 0), "{code} should retry");
            assert!(policy.is_retryable(&err(code), 4));
            assert!(!policy.is_retryable(&err(code), 5));
        }

        // Auth, InvalidCredential, MissingCredential, ContextWindowExceeded, Quota, Aborted do NOT retry.
        for non_retryable in [
            LlmFailureCode::Auth,
            LlmFailureCode::InvalidCredential,
            LlmFailureCode::MissingCredential,
            LlmFailureCode::ContextWindowExceeded,
            LlmFailureCode::Quota,
            LlmFailureCode::InvalidRequest,
            LlmFailureCode::Aborted,
        ] {
            assert!(
                !policy.is_retryable(&err(non_retryable), 0),
                "{non_retryable} must not retry by default"
            );
            assert_eq!(policy.decide(&err(non_retryable), 0, 0.0), RetryDecision::Stop);
        }
    }

    #[test]
    fn exponential_backoff_jitter_and_provider_retry_after_are_pure_and_bounded() {
        let policy = ResolvedRetryPolicy::default_normal();

        // Zero jitter: 500, 1000, 2000, 4000, 8000, capped at 10000.
        assert_eq!(policy.compute_backoff_ms(0, None, 0.0), 500);
        assert_eq!(policy.compute_backoff_ms(1, None, 0.0), 1_000);
        assert_eq!(policy.compute_backoff_ms(2, None, 0.0), 2_000);
        assert_eq!(policy.compute_backoff_ms(3, None, 0.0), 4_000);
        assert_eq!(policy.compute_backoff_ms(4, None, 0.0), 8_000);
        assert_eq!(policy.compute_backoff_ms(5, None, 0.0), 10_000);
        assert_eq!(policy.compute_backoff_ms(99, None, 0.0), 10_000);

        // Symmetric +/- 10% jitter around 1000 -> [900, 1100].
        assert_eq!(policy.compute_backoff_ms(1, None, -1.0), 900);
        assert_eq!(policy.compute_backoff_ms(1, None, 1.0), 1_100);

        // Provider Retry-After overrides smaller local delay, still capped at max_delay_ms.
        let rate_err = err(LlmFailureCode::RateLimit).with_retry_after_ms(3_500);
        assert_eq!(
            policy.decide(&rate_err, 0, 0.0),
            RetryDecision::Retry { delay_ms: 3_500 }
        );
        let huge_hint = err(LlmFailureCode::RateLimit).with_retry_after_ms(99_000);
        assert_eq!(
            policy.decide(&huge_hint, 0, 0.0),
            RetryDecision::Retry { delay_ms: 10_000 }
        );
    }

    #[test]
    fn resolve_retry_policy_rejects_invalid_bounds_and_duplicates() {
        let dup = resolve_retry_policy(
            Some(RetryPolicyConfig::Normal {
                max_retries: Some(2),
                retryable_codes: Some(vec![LlmFailureCode::Server, LlmFailureCode::Server]),
                backoff: None,
            }),
            "p.retry",
        );
        assert_eq!(dup.unwrap_err().code, LlmFailureCode::InvalidConfig);

        let inverted = resolve_retry_policy(
            Some(RetryPolicyConfig::Always {
                backoff: Some(BackoffConfig {
                    initial_delay_ms: Some(5_000),
                    max_delay_ms: Some(1_000),
                    jitter_ratio: Some(0.1),
                }),
            }),
            "p.retry",
        );
        assert_eq!(inverted.unwrap_err().code, LlmFailureCode::InvalidConfig);
    }
}
