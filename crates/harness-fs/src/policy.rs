//! Filesystem observation policy (`ObservedStateGate`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/fs-observation-policy/src/types.ts:1-29` (`FsObservationActor`)
//!   - `upstream/dsh/packages/fs/fs-observation-policy/src/index.ts:20-141` (`ObservedStateGate`:
//!     `writeIntent`, `editIntent`, `deleteIntent`, `requirePresent`, `observe`, `clear`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `docs/blood-design.md` §1 & §7 (fail-closed mutation guards with structured
//!     `FS_NOT_OBSERVED` / `FS_NOT_FOUND` errors)
//! - **Own design (`own-design`)**:
//!   - Replaces JS `WeakMap<object, Map<string, FsObservation>>` with thread-safe
//!     `Mutex<HashMap<FsObservationOwner, HashMap<FsTargetKey, FsObservation>>>` keyed by
//!     opaque [`FsObservationOwner`] string identifiers (registered in `known_differences`).

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use harness_types::SessionId;

use crate::types::{FsError, FsErrorCode, FsObservation, FsTarget, FsTargetKey, FsVersion, FsWriteIntent};

/// Opaque owner key identifying the session/actor that owns observed-file state
/// (`own-design` synchronous Rust substitute for DSH `FsObservationActor.agent.session`
/// `WeakMap` object identity; `upstream/dsh/packages/fs/fs-observation-policy/src/types.ts:20-28`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FsObservationOwner(String);

impl FsObservationOwner {
    /// Construct an opaque observation owner key from any non-empty identifier string.
    ///
    /// Returns `None` if `id` is empty or whitespace-only.
    pub fn new(id: impl Into<String>) -> Option<Self> {
        let s = id.into();
        if s.trim().is_empty() {
            None
        } else {
            Some(Self(s))
        }
    }

    /// Borrow the underlying opaque owner key string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&SessionId> for FsObservationOwner {
    fn from(id: &SessionId) -> Self {
        Self(id.as_str().to_owned())
    }
}

impl From<SessionId> for FsObservationOwner {
    fn from(id: SessionId) -> Self {
        Self(id.as_str().to_owned())
    }
}

impl fmt::Display for FsObservationOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Per-owner observed-file state and guarded mutation intent decider
/// (`upstream/dsh/packages/fs/fs-observation-policy/src/index.ts:20-103`).
///
/// Records authoritative `Present { version }` and `Absent` observations per
/// `(FsObservationOwner, FsTargetKey)` pair, and derives write/edit/delete guards:
/// - `write_intent`: unseen or `Absent` (or no owner) -> `CreateIfAbsent`; `Present { version }` -> `ReplaceIfVersion { version }`.
/// - `edit_intent` / `delete_intent`: unseen or no owner -> `FS_NOT_OBSERVED`; `Absent` -> `FS_NOT_FOUND`; `Present { version }` -> `Ok(version)`.
#[derive(Debug, Default)]
pub struct ObservedStateGate {
    observed: Mutex<HashMap<FsObservationOwner, HashMap<FsTargetKey, FsObservation>>>,
}

impl ObservedStateGate {
    /// Create an empty [`ObservedStateGate`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Look up the latest recorded observation for `(owner, target)`.
    pub fn get(&self, owner: &FsObservationOwner, target: &FsTarget) -> Option<FsObservation> {
        let map = self
            .observed
            .lock()
            .expect("ObservedStateGate mutex poisoned");
        map.get(owner)
            .and_then(|by_target| by_target.get(&target.target_key))
            .cloned()
    }

    /// Record an authoritative `Present` or `Absent` observation for `(owner, target)`
    /// (`fs-observation-policy/src/index.ts:98-101`).
    ///
    /// When `owner` is `None` (e.g. a direct call without a session), this is a no-op.
    pub fn observe(
        &self,
        owner: Option<&FsObservationOwner>,
        target: &FsTarget,
        observation: FsObservation,
    ) {
        let Some(owner) = owner else {
            return;
        };
        let mut map = self
            .observed
            .lock()
            .expect("ObservedStateGate mutex poisoned");
        map.entry(owner.clone())
            .or_default()
            .insert(target.target_key.clone(), observation);
    }

    /// Decide the write intent for `target` under `owner`
    /// (`fs-observation-policy/src/index.ts:62-68`):
    /// - confirmed `Present { version }` -> [`FsWriteIntent::ReplaceIfVersion`]
    /// - unseen, confirmed `Absent`, or no owner -> [`FsWriteIntent::CreateIfAbsent`]
    pub fn write_intent(
        &self,
        owner: Option<&FsObservationOwner>,
        target: &FsTarget,
    ) -> FsWriteIntent {
        let prior = owner.and_then(|o| self.get(o, target));
        match prior {
            Some(FsObservation::Present { version }) => FsWriteIntent::ReplaceIfVersion { version },
            Some(FsObservation::Absent) | None => FsWriteIntent::CreateIfAbsent,
        }
    }

    /// Decide the edit version guard for `target` under `owner`
    /// (`fs-observation-policy/src/index.ts:75-77`).
    pub fn edit_intent(
        &self,
        owner: Option<&FsObservationOwner>,
        target: &FsTarget,
    ) -> Result<FsVersion, FsError> {
        self.require_present(owner, target, "edit")
    }

    /// Decide the delete version guard for `target` under `owner`
    /// (`fs-observation-policy/src/index.ts:80-82`).
    pub fn delete_intent(
        &self,
        owner: Option<&FsObservationOwner>,
        target: &FsTarget,
    ) -> Result<FsVersion, FsError> {
        self.require_present(owner, target, "delete")
    }

    fn require_present(
        &self,
        owner: Option<&FsObservationOwner>,
        target: &FsTarget,
        verb: &str,
    ) -> Result<FsVersion, FsError> {
        let prior = owner.and_then(|o| self.get(o, target));
        match (owner, prior) {
            (None, _) | (Some(_), None) => Err(FsError::new(
                FsErrorCode::NotObserved,
                format!("{verb} requires reading \"{}\" first", target.display_path),
                "prior present observation of target file",
                "target has not been observed in this session",
                "harness-fs::policy::ObservedStateGate::require_present (dsh fs-observation-policy/src/index.ts:87-89)",
                "read the target file first before attempting edit or delete",
            )),
            (Some(_), Some(FsObservation::Absent)) => Err(FsError::new(
                FsErrorCode::NotFound,
                format!("cannot {verb} \"{}\": not found", target.display_path),
                "existing file (present observation)",
                "target was previously observed as absent",
                "harness-fs::policy::ObservedStateGate::require_present (dsh fs-observation-policy/src/index.ts:90-92)",
                "create the file with write before editing or deleting it",
            )),
            (Some(_), Some(FsObservation::Present { version })) => Ok(version),
        }
    }

    /// Drop all recorded state (matches `gate.clear()` on disposal; `index.ts:54-56`).
    pub fn clear(&self) {
        self.observed
            .lock()
            .expect("ObservedStateGate mutex poisoned")
            .clear();
    }

    /// Drop recorded state for one owner (e.g. when a session closes).
    pub fn clear_owner(&self, owner: &FsObservationOwner) {
        self.observed
            .lock()
            .expect("ObservedStateGate mutex poisoned")
            .remove(owner);
    }
}
