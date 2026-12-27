//! Shared internal utilities for `harness-cordis`: service-name normalization and ordered
//! `DisposableList`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/utils.ts:6-41` (`DisposableList<T>`: monotonic sequence
//!     keys, `push`, `delete`, reverse-order `clear`)
//!   - `upstream/dsh/vendor/cordis/src/utils.ts:309-311` (`normalizeServiceName`: `.` -> `:`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt` (explicit validation at boundaries; no silent malformed names)
//!   - `upstream/blood-guide/ownership.txt` (LIFO teardown discipline)
//! - **Own design (`own-design`)**:
//!   - `normalize_service_name` returns structured `Result<String, HarnessError>` rejecting empty
//!     names or empty colon-separated segments instead of silently accepting empty keys.
//!   - `DisposableList<T>` uses `BTreeMap<u64, T>` keyed by monotonic `u64` sequence numbers for
//!     deterministic iteration and O(log n) removal without JS `WeakMap` identity semantics.

use std::collections::BTreeMap;

use harness_types::{ErrorCode, HarnessError};

/// Normalize a Cordis service name by replacing legacy dot separators (`.`) with colons (`:`).
///
/// Mirrors `normalizeServiceName` (`upstream/dsh/vendor/cordis/src/utils.ts:309`).
/// Rejects empty names, whitespace-padded names, and empty colon-separated segments (e.g. `":a"`,
/// `"a:"`, `"a::b"`) with a structured `HarnessError { code: ErrorCode::InvalidInput, .. }`.
pub fn normalize_service_name(name: &str) -> Result<String, HarnessError> {
    if name.is_empty() || name.trim() != name {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "non-empty service name without leading or trailing whitespace",
            format!("{name:?}"),
            "harness-cordis::utils::normalize_service_name (upstream: vendor/cordis/src/utils.ts:309)",
            "pass a non-empty service identifier such as \"db\" or \"std:fs\"",
        ));
    }

    let normalized = if name.contains('.') {
        name.replace('.', ":")
    } else {
        name.to_owned()
    };

    if normalized.split(':').any(|segment| segment.is_empty()) {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "service name with non-empty colon-separated segments",
            format!("{name:?} (normalized to {normalized:?})"),
            "harness-cordis::utils::normalize_service_name (upstream: vendor/cordis/src/utils.ts:309)",
            "remove leading, trailing, or consecutive '.' / ':' separators",
        ));
    }

    Ok(normalized)
}

/// Ordered collection of disposable entries supporting key-based removal and reverse (LIFO) drain.
///
/// Mirrors `DisposableList<T>` (`upstream/dsh/vendor/cordis/src/utils.ts:6-41`).
#[derive(Debug)]
pub(crate) struct DisposableList<T> {
    next_sn: u64,
    entries: BTreeMap<u64, T>,
}

impl<T> Default for DisposableList<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> DisposableList<T> {
    /// Create an empty `DisposableList`.
    pub(crate) fn new() -> Self {
        Self {
            next_sn: 0,
            entries: BTreeMap::new(),
        }
    }

    /// Number of live entries currently tracked.
    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no entries are currently tracked.
    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Append `value` and return its monotonic sequence key for targeted removal.
    pub(crate) fn push(&mut self, value: T) -> u64 {
        self.next_sn += 1;
        let sn = self.next_sn;
        self.entries.insert(sn, value);
        sn
    }

    /// Remove an entry by sequence key. Returns the removed value if still present.
    pub(crate) fn remove(&mut self, sn: u64) -> Option<T> {
        self.entries.remove(&sn)
    }

    /// Remove and return all entries in reverse registration order (LIFO).
    ///
    /// Mirrors `DisposableList.clear()` (`upstream/dsh/vendor/cordis/src/utils.ts:28-31`).
    pub(crate) fn drain_reverse(&mut self) -> Vec<T> {
        let taken = std::mem::take(&mut self.entries);
        taken.into_values().rev().collect()
    }

    /// Iterate live entries in registration order.
    pub(crate) fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_service_name_converts_dots_and_validates_segments() {
        assert_eq!(normalize_service_name("db").unwrap(), "db");
        assert_eq!(normalize_service_name("std.fs").unwrap(), "std:fs");
        assert_eq!(normalize_service_name("std:fs").unwrap(), "std:fs");
        assert_eq!(normalize_service_name("a.b:c").unwrap(), "a:b:c");

        for bad in ["", " ", " db", "db ", ":a", "a:", "a::b", "a..b", "."] {
            let err = normalize_service_name(bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidInput, "input was {bad:?}");
        }
    }

    #[test]
    fn disposable_list_drains_in_reverse_registration_order() {
        let mut list = DisposableList::new();
        let k1 = list.push("first");
        let k2 = list.push("second");
        let _k3 = list.push("third");

        assert_eq!(list.len(), 3);
        assert_eq!(list.remove(k2), Some("second"));
        assert_eq!(list.remove(k2), None);
        assert_eq!(list.len(), 2);

        let drained = list.drain_reverse();
        assert_eq!(drained, vec!["third", "first"]);
        assert!(list.is_empty());
        assert_eq!(list.remove(k1), None);
    }
}
