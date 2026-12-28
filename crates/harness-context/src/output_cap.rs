//! Output space of a summary request inside the summary model's context window.
//!
//! Because input size is estimated, part of the remaining room stays unused:
//! one quarter of the room, capped at [`MARGIN_TOKENS`] (`32_768` tokens).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/compaction/compaction-basic/src/output-cap.ts:1-39`
//!     (`MARGIN_TOKENS`, `MARGIN_ROOM_SHARE`, `fittedOutputCap`, `inputBudget`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure arithmetic, zero I/O)
//!   - `upstream/blood-guide/traps.txt:21-22` (overflow-safe `i128` intermediates with explicit
//!     clamping to `i64`; exact integer floor/ceil matching IEEE-754 `Math.floor`/`Math.ceil`)

/// Largest part of the remaining room held back for estimate error (`output-cap.ts:11`).
pub const MARGIN_TOKENS: u64 = 32_768;

/// The margin is one part in this many of the room, up to [`MARGIN_TOKENS`] (`output-cap.ts:14`).
pub const MARGIN_ROOM_SHARE: u64 = 4;

/// Output cap for one summary request.
///
/// Mirrors `fittedOutputCap` (`upstream/dsh/packages/compaction/compaction-basic/src/output-cap.ts:23-26`):
/// ```text
/// room = context_window - input_tokens
/// available = floor(room - min(MARGIN_TOKENS, room / MARGIN_ROOM_SHARE))
/// result = min(max_tokens, available)
/// ```
///
/// Returns a non-positive value (`<= 0`) when the input leaves no usable output space
/// (for instance `room <= 1` yields `0`, and `input_tokens > context_window` yields a negative
/// integer matching JS `Math.floor(room * 3 / 4)`).
pub fn fitted_output_cap(max_tokens: u64, context_window: u64, input_tokens: u64) -> i64 {
    let room = (context_window as i128) - (input_tokens as i128);
    let share = MARGIN_ROOM_SHARE as i128;
    let margin = MARGIN_TOKENS as i128;

    // room / share <= margin  <=>  room <= margin * share (exact for all integers, incl. room < 0)
    let available = if room <= margin * share {
        // room - room / share = (share - 1) * room / share; div_euclid(share) == floor(num / share)
        // because share == 4 > 0.
        ((share - 1) * room).div_euclid(share)
    } else {
        room - margin
    };

    let capped = available.min(max_tokens as i128);
    clamp_i128_to_i64(capped)
}

/// Largest input whose [`fitted_output_cap`] still reaches `min_summary_tokens`.
///
/// Mirrors `inputBudget` (`upstream/dsh/packages/compaction/compaction-basic/src/output-cap.ts:34-39`):
/// ```text
/// room = if min_summary_tokens <= MARGIN_TOKENS * (MARGIN_ROOM_SHARE - 1) {
///     ceil(min_summary_tokens * MARGIN_ROOM_SHARE / (MARGIN_ROOM_SHARE - 1))
/// } else {
///     min_summary_tokens + MARGIN_TOKENS
/// }
/// result = context_window - room
/// ```
///
/// Returns a non-positive value (`<= 0`) when `context_window` cannot fit `min_summary_tokens`
/// plus its safety margin.
pub fn input_budget(min_summary_tokens: u64, context_window: u64) -> i64 {
    let share = MARGIN_ROOM_SHARE as i128;
    let margin = MARGIN_TOKENS as i128;
    let min_out = min_summary_tokens as i128;
    let linear_cutoff = margin * (share - 1);

    let room = if min_out <= linear_cutoff {
        // ceil(min_out * share / (share - 1)) for min_out >= 0
        let denom = share - 1;
        (min_out * share + denom - 1) / denom
    } else {
        min_out + margin
    };

    clamp_i128_to_i64((context_window as i128) - room)
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    if value > i64::MAX as i128 {
        i64::MAX
    } else if value < i64::MIN as i128 {
        i64::MIN
    } else {
        value as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fitted_output_cap_respects_max_tokens_quarter_share_and_margin_cap() {
        // Large room > 131_072: margin capped at MARGIN_TOKENS (32_768).
        // room = 200_000 -> available = 200_000 - 32_768 = 167_232, capped by max_tokens 65_536.
        assert_eq!(fitted_output_cap(65_536, 250_000, 50_000), 65_536);
        assert_eq!(fitted_output_cap(200_000, 250_000, 50_000), 167_232);

        // Boundary room == 131_072 (MARGIN_TOKENS * 4): 131_072 - 32_768 = 98_304.
        assert_eq!(fitted_output_cap(200_000, 200_000, 68_928), 98_304);

        // Small room < 131_072: quarter share with floor semantics.
        // room = 100 -> 100 - 25 = 75
        assert_eq!(fitted_output_cap(65_536, 1_000, 900), 75);
        // room = 101 -> floor(101 - 25.25) = floor(75.75) = 75
        assert_eq!(fitted_output_cap(65_536, 1_001, 900), 75);
        // room = 102 -> floor(102 - 25.5) = floor(76.5) = 76
        assert_eq!(fitted_output_cap(65_536, 1_002, 900), 76);
        // room = 103 -> floor(103 - 25.75) = floor(77.25) = 77
        assert_eq!(fitted_output_cap(65_536, 1_003, 900), 77);
    }

    #[test]
    fn fitted_output_cap_non_positive_when_window_full_or_exceeded() {
        // room = 1 -> floor(0.75) = 0
        assert_eq!(fitted_output_cap(16_384, 1_000, 999), 0);
        // room = 0 -> 0
        assert_eq!(fitted_output_cap(16_384, 1_000, 1_000), 0);
        // room = -1 -> floor(-0.75) = -1
        assert_eq!(fitted_output_cap(16_384, 1_000, 1_001), -1);
        // room = -4 -> floor(-3) = -3
        assert_eq!(fitted_output_cap(16_384, 1_000, 1_004), -3);
        // room = -5 -> floor(-3.75) = -4
        assert_eq!(fitted_output_cap(16_384, 1_000, 1_005), -4);
    }

    #[test]
    fn input_budget_exact_duality_with_fitted_output_cap() {
        let windows = [32_768u64, 128_000, 200_000, 1_000_000];
        let mins = [1u64, 2, 3, 4, 1_000, 16_384, 65_536, 98_303, 98_304, 98_305, 120_000];

        for &window in &windows {
            for &min_out in &mins {
                let budget = input_budget(min_out, window);
                if budget >= 0 {
                    let b = budget as u64;
                    assert!(
                        fitted_output_cap(u64::MAX, window, b) >= min_out as i64,
                        "budget={b} should fit min_out={min_out} in window={window}"
                    );
                    assert!(
                        fitted_output_cap(u64::MAX, window, b + 1) < min_out as i64,
                        "budget+1={} should NOT fit min_out={min_out} in window={window}",
                        b + 1
                    );
                } else {
                    // Even 0 input tokens cannot satisfy min_out in this window.
                    assert!(
                        fitted_output_cap(u64::MAX, window, 0) < min_out as i64,
                        "window={window} should not fit min_out={min_out} when budget={budget}"
                    );
                }
            }
        }
    }

    #[test]
    fn input_budget_non_positive_cases() {
        // min_summary_tokens = 16_384 requires room = ceil(16384 * 4 / 3) = 21_846
        assert_eq!(input_budget(16_384, 21_846), 0);
        assert_eq!(input_budget(16_384, 21_845), -1);
        assert_eq!(input_budget(16_384, 10_000), -11_846);
    }
}
