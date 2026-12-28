//! Model-facing subagent names, slash-separated tree paths, and in-flight sibling reservations.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/subagent/subagent/src/names.ts:1-113` (`ROOT_AGENT_NAME`,
//!     `NAME_PATTERN`, `isAgentName`, `joinAgentPath`, `agentAddress`, `parentAgentPath`,
//!     `SiblingNameReservation`, `SiblingNameReservations`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/ownership.txt:42-48` & `AGENTS.md` §4 Invariant #4 (`#[must_use]`
//!     [`SiblingNameReservation`] with consuming `release(self)` so pending sibling names are
//!     explicitly released upon catalog commit or startup rollback)

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use harness_types::SessionId;

use crate::error::{SubagentError, SubagentErrorCode};

/// Fixed model-facing name of the root agent; no child may take it (`names.ts:13`).
pub const ROOT_AGENT_NAME: &str = "lead";

/// Maximum length of one child name segment so a 36-char UUID never matches (`names.ts:16`).
pub const MAX_AGENT_NAME_LEN: usize = 32;

/// Whether `value` is a valid child agent name (`names.ts:23-25`):
/// 1..=32 ASCII lowercase letters, digits, or hyphens, starting with a lowercase letter,
/// and never equal to `"lead"`.
pub fn is_agent_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_AGENT_NAME_LEN {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    if !bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    value != ROOT_AGENT_NAME
}

/// Append a child's catalog name to its creator's path (`names.ts:34-37`).
///
/// The root's path is `Some("")`. Returns `None` if either ancestor or child is unnamed.
pub fn join_agent_path(parent_path: Option<&str>, name: Option<&str>) -> Option<String> {
    let parent = parent_path?;
    let child = name?;
    if parent.is_empty() {
        Some(child.to_owned())
    } else {
        Some(format!("{parent}/{child}"))
    }
}

/// Select the model-facing address of one tree member (`names.ts:46-49`).
pub fn agent_address(path: Option<&str>, id: &SessionId) -> String {
    match path {
        Some("") => ROOT_AGENT_NAME.to_owned(),
        Some(p) => p.to_owned(),
        None => id.as_str().to_owned(),
    }
}

/// Remove the last name segment from a non-empty descendant path (`names.ts:56-59`).
///
/// Returns `""` when the creator is the root.
pub fn parent_agent_path(path: &str) -> &str {
    match path.rfind('/') {
        Some(sep) => &path[..sep],
        None => "",
    }
}

/// Sibling name held from admission until catalog commit or startup rollback (`names.ts:62-66`).
///
/// Consuming [`SiblingNameReservation::release`] explicitly returns the name to the pool
/// (Invariant #4); [`Drop`] also cleans up as a safety net against panic unwinds.
#[must_use = "explicitly call `.release()` when the catalog entry commits or startup rolls back"]
#[derive(Debug)]
pub struct SiblingNameReservation {
    parent_id: SessionId,
    name: String,
    generation: u64,
    store: Arc<Mutex<BTreeMap<SessionId, (u64, BTreeSet<String>)>>>,
    released: bool,
}

impl SiblingNameReservation {
    /// Borrow the reserved sibling name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Consume this reservation and return the name to the pool (`names.ts:105-110`).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut map) = self.store.lock() {
            let remove_entry = if let Some((gen_id, set)) = map.get_mut(&self.parent_id) {
                if *gen_id == self.generation {
                    set.remove(&self.name);
                    set.is_empty()
                } else {
                    false
                }
            } else {
                false
            };
            if remove_entry {
                map.remove(&self.parent_id);
            }
        }
    }
}

impl Drop for SiblingNameReservation {
    fn drop(&mut self) {
        self.release_inner();
    }
}

/// Names claimed by in-flight child creations, keyed by creator [`SessionId`] (`names.ts:69-113`).
#[derive(Debug, Default, Clone)]
pub struct SiblingNameReservations {
    next_gen: Arc<Mutex<u64>>,
    pending: Arc<Mutex<BTreeMap<SessionId, (u64, BTreeSet<String>)>>>,
}

impl SiblingNameReservations {
    pub fn new() -> Self {
        Self::default()
    }

    /// Claim a unique sibling name synchronously before startup work (`names.ts:80-112`).
    ///
    /// - Omitting `requested` chooses the first free `agent-1`, `agent-2`, ...
    /// - Providing an invalid name returns [`SubagentErrorCode::InvalidAgentName`].
    /// - Providing an already committed or pending name returns [`SubagentErrorCode::DuplicateAgentName`].
    pub fn reserve(
        &self,
        parent_id: &SessionId,
        committed: &BTreeSet<String>,
        requested: Option<&str>,
    ) -> Result<SiblingNameReservation, SubagentError> {
        let location =
            "harness-subagent::names::SiblingNameReservations::reserve (upstream: packages/subagent/subagent/src/names.ts:80-112)";
        let mut map = self.pending.lock().map_err(|_| {
            SubagentError::new(
                SubagentErrorCode::ContinuationUnavailable,
                "unpoisoned reservation lock",
                "sibling name reservation lock poisoned",
                location,
                "recreate the subagent manager",
            )
        })?;

        let (generation, set) = if let Some(entry) = map.get_mut(parent_id) {
            (entry.0, &mut entry.1)
        } else {
            let mut gen_guard = self.next_gen.lock().map_err(|_| {
                SubagentError::new(
                    SubagentErrorCode::ContinuationUnavailable,
                    "unpoisoned generation counter lock",
                    "sibling name generation lock poisoned",
                    location,
                    "recreate the subagent manager",
                )
            })?;
            *gen_guard = gen_guard.wrapping_add(1);
            let g = *gen_guard;
            map.insert(parent_id.clone(), (g, BTreeSet::new()));
            let entry = map.get_mut(parent_id).expect("just inserted");
            (entry.0, &mut entry.1)
        };

        let is_taken = |candidate: &str, committed: &BTreeSet<String>, pending: &BTreeSet<String>| {
            committed.contains(candidate) || pending.contains(candidate)
        };

        let chosen = match requested {
            None => {
                let mut ordinal: u64 = 1;
                loop {
                    let candidate = format!("agent-{ordinal}");
                    if !is_taken(&candidate, committed, set) {
                        break candidate;
                    }
                    ordinal += 1;
                }
            }
            Some(req) => {
                if !is_agent_name(req) {
                    if set.is_empty() {
                        map.remove(parent_id);
                    }
                    return Err(SubagentError::new(
                        SubagentErrorCode::InvalidAgentName,
                        format!(
                            "1-{MAX_AGENT_NAME_LEN} lowercase letters, digits, or hyphens starting with a letter, other than \"{ROOT_AGENT_NAME}\""
                        ),
                        format!("agent name \"{req}\" is invalid"),
                        location,
                        "choose a valid child name such as `researcher` or `agent-1`",
                    ));
                }
                if is_taken(req, committed, set) {
                    if set.is_empty() {
                        map.remove(parent_id);
                    }
                    return Err(SubagentError::new(
                        SubagentErrorCode::DuplicateAgentName,
                        format!("unique sibling agent name under parent \"{parent_id}\""),
                        format!("agent name \"{req}\" is already used by another subagent you created"),
                        location,
                        "choose a distinct name not already used by a sibling",
                    ));
                }
                req.to_owned()
            }
        };

        set.insert(chosen.clone());
        Ok(SiblingNameReservation {
            parent_id: parent_id.clone(),
            name: chosen,
            generation,
            store: Arc::clone(&self.pending),
            released: false,
        })
    }

    /// Count currently held in-flight reservations for `parent_id` (diagnostic/testing helper).
    pub fn pending_count(&self, parent_id: &SessionId) -> usize {
        self.pending
            .lock()
            .ok()
            .and_then(|m| m.get(parent_id).map(|(_, s)| s.len()))
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_rules_match_upstream_regex_and_reserved_root() {
        assert!(is_agent_name("a"));
        assert!(is_agent_name("agent-1"));
        assert!(is_agent_name("reviewer-2026"));
        assert!(is_agent_name(&"a".repeat(32)));

        // Reserved root name rejected
        assert!(!is_agent_name("lead"));
        // Empty, uppercase, leading digit/hyphen, slash, underscore, >32 chars (including 36-char UUID)
        assert!(!is_agent_name(""));
        assert!(!is_agent_name("Lead"));
        assert!(!is_agent_name("Agent-1"));
        assert!(!is_agent_name("1agent"));
        assert!(!is_agent_name("-agent"));
        assert!(!is_agent_name("a/b"));
        assert!(!is_agent_name("a_b"));
        assert!(!is_agent_name(&"a".repeat(33)));
        assert!(!is_agent_name("550e8400-e29b-41d4-a716-446655440000"));
    }

    #[test]
    fn path_helpers_and_auto_naming_reservations() {
        let root_id = SessionId::new("root-1").unwrap();
        let child_id = SessionId::new("child-1").unwrap();

        assert_eq!(join_agent_path(Some(""), Some("reviewer")).as_deref(), Some("reviewer"));
        assert_eq!(
            join_agent_path(Some("reviewer"), Some("checker")).as_deref(),
            Some("reviewer/checker")
        );
        assert_eq!(join_agent_path(None, Some("checker")), None);
        assert_eq!(join_agent_path(Some("reviewer"), None), None);
        assert_eq!(agent_address(Some(""), &root_id), "lead");
        assert_eq!(agent_address(Some("reviewer/checker"), &child_id), "reviewer/checker");
        assert_eq!(agent_address(None, &child_id), "child-1");
        assert_eq!(parent_agent_path("reviewer/checker"), "reviewer");
        assert_eq!(parent_agent_path("reviewer"), "");

        let reservations = SiblingNameReservations::new();
        let mut committed = BTreeSet::new();
        committed.insert("agent-1".to_owned());

        // Auto-select skips committed agent-1 -> picks agent-2, then concurrent picks agent-3
        let r2 = reservations.reserve(&root_id, &committed, None).unwrap();
        assert_eq!(r2.name(), "agent-2");
        let r3 = reservations.reserve(&root_id, &committed, None).unwrap();
        assert_eq!(r3.name(), "agent-3");
        assert_eq!(reservations.pending_count(&root_id), 2);

        // Duplicate pending or committed rejected
        assert_eq!(
            reservations
                .reserve(&root_id, &committed, Some("agent-2"))
                .unwrap_err()
                .code,
            SubagentErrorCode::DuplicateAgentName
        );
        assert_eq!(
            reservations
                .reserve(&root_id, &committed, Some("lead"))
                .unwrap_err()
                .code,
            SubagentErrorCode::InvalidAgentName
        );

        // Releasing agent-2 frees it for reuse
        r2.release();
        let r2_again = reservations.reserve(&root_id, &committed, None).unwrap();
        assert_eq!(r2_again.name(), "agent-2");
        r2_again.release();
        r3.release();
        assert_eq!(reservations.pending_count(&root_id), 0);
    }
}
