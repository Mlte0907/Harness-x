//! Browser-safe formatting and linear-time recognition of persisted spill-policy notices.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill-policy/src/notice.ts:1-59`
//!     (`formatSpillNotice`, `hasSpillNotice`, `isOmission`)
//!   - `upstream/dsh/packages/util/output-retention/src/index.ts:13-16,374-383`
//!     (`Omitted`, `describeOmitted`)
//!   - Tests mirrored:
//!     `upstream/dsh/packages/spill/spill-policy/tests/notice.spec.ts:1-56`
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed [`Omitted`] enum)
//!   - `upstream/blood-guide/traps.txt:19-28` (zero regex backtracking, O(N) byte scanning,
//!     UTF-8 boundary safe slicing, safe JS integer upper bound, DoS input cap)

use crate::types::{SpillLocator, MAX_SAFE_JS_INTEGER, MAX_SPILL_CONTENT_BYTES};

const OPEN: &str = "(";
const CLOSE: &str = ")";
const LOCATION: &str = " Full formatted result stored at: ";
const GUIDANCE_SEPARATOR: &str = ". ";
const SEPARATOR: &str = "\n\n";
const SEPARATOR_OPEN: &str = "\n\n(";

/// How much text content the retainer omitted (`output-retention/src/index.ts:13-16`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Omitted {
    /// Nothing was omitted.
    None,
    /// Exact byte count omitted.
    Exact(u64),
    /// Content was omitted without an exact count.
    Unknown,
}

/// Standardized, false-precision-safe omission clause for bytes
/// (`output-retention/src/index.ts:374-383`).
pub fn describe_omitted_bytes(omitted: Omitted) -> String {
    match omitted {
        Omitted::None => String::new(),
        Omitted::Exact(count) => format!("Omitted {count} bytes."),
        Omitted::Unknown => "More bytes were omitted.".to_owned(),
    }
}

/// Format the notice appended to a retained preview, preserving its exact historical spelling
/// (`notice.ts:21-24`).
///
/// Returns the complete parenthesized notice without a leading preview separator.
pub fn format_spill_notice(
    omitted: Omitted,
    locator: &SpillLocator,
    retrieval_hint: &str,
    images: u64,
) -> String {
    let image_notice = if images > 0 {
        format!(" Omitted {images} images.")
    } else {
        String::new()
    };
    format!(
        "{OPEN}{}{image_notice}{LOCATION}{}{GUIDANCE_SEPARATOR}{retrieval_hint}{CLOSE}",
        describe_omitted_bytes(omitted),
        locator.as_str(),
    )
}

/// Parse a canonical non-negative safe JS decimal integer (`"0"` or `[1-9][0-9]*` <= `2^53 - 1`).
fn parse_canonical_safe_int(digits: &str, allow_zero: bool) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let bytes = digits.as_bytes();
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    if !allow_zero && bytes[0] == b'0' {
        return None;
    }
    if !bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let val = digits.parse::<u64>().ok()?;
    if val > MAX_SAFE_JS_INTEGER {
        return None;
    }
    Some(val)
}

/// Validate the omission clause between `(` and ` Full formatted result stored at: `
/// (`notice.ts:26-38`).
fn is_omission(mut text: &str) -> bool {
    // Optional trailing ` Omitted <positive-safe-int> images.`
    if let Some(without_suffix) = text.strip_suffix(" images.") {
        if let Some(idx) = without_suffix.rfind(" Omitted ") {
            let digits = &without_suffix[idx + " Omitted ".len()..];
            if parse_canonical_safe_int(digits, false).is_none() {
                return false;
            }
            text = &without_suffix[..idx];
        } else {
            return false;
        }
    }

    if text.is_empty() || text == "More bytes were omitted." {
        return true;
    }

    let Some(rest) = text.strip_prefix("Omitted ") else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(" bytes.") else {
        return false;
    };
    parse_canonical_safe_int(digits, true).is_some()
}

/// Recognize a final spill-policy notice in persisted text, including notice-only output
/// (`notice.ts:47-59`).
///
/// Identifies the text convention in O(N) time without regex backtracking; fails closed (`false`)
/// for empty strings, missing closing `)`, or inputs exceeding [`MAX_SPILL_CONTENT_BYTES`].
pub fn has_spill_notice(text: &str) -> bool {
    if text.len() > MAX_SPILL_CONTENT_BYTES || !text.ends_with(CLOSE) {
        return false;
    }
    let mut start: usize = 0;
    loop {
        let next = text[start..]
            .find(SEPARATOR_OPEN)
            .map(|rel| start + rel);
        let candidate_end = match next {
            Some(pos) => pos,
            None => text.len() - CLOSE.len(),
        };
        let candidate = &text[start..candidate_end];
        if candidate.starts_with(OPEN) {
            if let Some(loc_rel) = candidate[OPEN.len()..].find(LOCATION) {
                let location = OPEN.len() + loc_rel;
                if is_omission(&candidate[OPEN.len()..location]) {
                    let after_location = start + location + LOCATION.len();
                    if after_location <= text.len()
                        && text[after_location..].contains(GUIDANCE_SEPARATOR)
                    {
                        return true;
                    }
                }
            }
        }
        match next {
            Some(pos) => start = pos + SEPARATOR.len(),
            None => return false,
        }
    }
}
