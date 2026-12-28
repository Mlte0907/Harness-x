//! Descriptor revision tracking and `settings/document-updated` emission decisions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:220,297-335`
//!     (`revisions` map, initial revision `0`, `+1` on raw change, `autoGenerate`
//!     default `true`, emit on raw or `autoGenerate` change, disappeared id clears
//!     `raw`, increments revision `+1`, and emits once)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:68-77`
//!     (`settings/document-updated` event signature)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 namespace/byte limits,
//!     checked revision arithmetic fail-closed on `u64::MAX`, transactional state
//!     update so an error never leaves partial mutations, `Debug` redacts `raw` to length)

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::schema::{MAX_KEY_BYTES, MAX_STRING_BYTES};
use crate::{check_bytes, check_count, SettingsFormError, SettingsFormErrorCode};

/// Cordis event emitted when a profile entry's form values, availability, or page policy change
/// (`settings/src/types.ts:75`, `index.ts:311,331`).
pub const EVENT_DOCUMENT_UPDATED: &str = "settings/document-updated";

/// Bar v2 cap on tracked namespaces in one [`RevisionTracker`].
pub const MAX_NAMESPACES: usize = 1_024;

/// One active entry snapshot fed into [`RevisionTracker::describe`]
/// (`settings/src/index.ts:305-312`).
#[derive(Clone, PartialEq, Eq)]
pub struct DescribeEntryInput {
    /// Loader entry id (map key in `this.revisions`, `index.ts:304,308`).
    pub entry_id: String,
    /// Profile namespace id (`entry.options.id as SettingsNamespace`, `index.ts:309`).
    pub ns: String,
    /// Serialized raw fingerprint (`JSON.stringify([uid, schema.toJSON(), config ?? {}])`, `index.ts:305`).
    pub raw: String,
    /// Optional `presentation.auto` override; `None` defaults to `true` (`index.ts:306`).
    pub auto_generate: Option<bool>,
}

impl DescribeEntryInput {
    /// Construct an entry snapshot with default `auto_generate` (`None` -> `true`).
    pub fn new(
        entry_id: impl Into<String>,
        ns: impl Into<String>,
        raw: impl Into<String>,
    ) -> Self {
        Self {
            entry_id: entry_id.into(),
            ns: ns.into(),
            raw: raw.into(),
            auto_generate: None,
        }
    }

    /// Override the automatic page policy (`presentation.auto`).
    pub fn with_auto_generate(mut self, auto_generate: bool) -> Self {
        self.auto_generate = Some(auto_generate);
        self
    }
}

impl fmt::Debug for DescribeEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DescribeEntryInput")
            .field("entry_id_len", &self.entry_id.len())
            .field("ns_len", &self.ns.len())
            .field("raw_len", &self.raw.len())
            .field("auto_generate", &self.auto_generate)
            .finish()
    }
}

/// Emitted `settings/document-updated` event payload (`settings/src/types.ts:75`).
#[derive(Clone, PartialEq, Eq)]
pub struct DocumentUpdatedEvent {
    /// Profile entry namespace id.
    pub ns: String,
    /// Entry's new revision number.
    pub revision: u64,
}

impl fmt::Debug for DocumentUpdatedEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DocumentUpdatedEvent")
            .field("ns_len", &self.ns.len())
            .field("revision", &self.revision)
            .finish()
    }
}

/// Resolved descriptor revision metadata returned for one active entry.
#[derive(Clone, PartialEq, Eq)]
pub struct DescribedEntryRevision {
    /// Loader entry id.
    pub entry_id: String,
    /// Profile namespace id.
    pub ns: String,
    /// Resolved `autoGenerate` policy (default `true`).
    pub auto_generate: bool,
    /// Entry's current monotonic revision.
    pub revision: u64,
}

impl fmt::Debug for DescribedEntryRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DescribedEntryRevision")
            .field("entry_id_len", &self.entry_id.len())
            .field("ns_len", &self.ns.len())
            .field("auto_generate", &self.auto_generate)
            .field("revision", &self.revision)
            .finish()
    }
}

/// Output of one [`RevisionTracker::describe`] pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescribeDecision {
    /// Active entries with their resolved `revision` and `auto_generate` flags.
    pub descriptors: Vec<DescribedEntryRevision>,
    /// Ordered `settings/document-updated` events to emit.
    pub events: Vec<DocumentUpdatedEvent>,
}

/// Stored per-entry revision state (`settings/src/index.ts:220`).
#[derive(Clone, PartialEq, Eq)]
pub struct NamespaceRevisionState {
    /// Last active raw fingerprint, or `None` after the entry disappeared.
    pub raw: Option<String>,
    /// Current monotonic revision.
    pub revision: u64,
    /// Profile namespace id.
    pub ns: String,
    /// Effective `autoGenerate` policy.
    pub auto_generate: bool,
}

impl fmt::Debug for NamespaceRevisionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NamespaceRevisionState")
            .field("raw_len", &self.raw.as_ref().map(String::len))
            .field("revision", &self.revision)
            .field("ns_len", &self.ns.len())
            .field("auto_generate", &self.auto_generate)
            .finish()
    }
}

/// Pure revision tracker implementing `SettingsForms.describe` revision and
/// `settings/document-updated` emission semantics (`settings/src/index.ts:220,297-335`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RevisionTracker {
    revisions: BTreeMap<String, NamespaceRevisionState>,
}

impl fmt::Debug for RevisionTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevisionTracker")
            .field("tracked_entries", &self.revisions.len())
            .finish()
    }
}

impl RevisionTracker {
    /// Create an empty [`RevisionTracker`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of tracked entry ids (active plus previously disappeared).
    pub fn len(&self) -> usize {
        self.revisions.len()
    }

    /// Whether no entries are tracked yet.
    pub fn is_empty(&self) -> bool {
        self.revisions.is_empty()
    }

    /// Look up stored revision state by Loader `entry_id`.
    pub fn get(&self, entry_id: &str) -> Option<&NamespaceRevisionState> {
        self.revisions.get(entry_id)
    }

    /// Seed one entry's stored revision state (e.g. for restore or overflow testing).
    pub fn seed_entry(
        &mut self,
        entry_id: impl Into<String>,
        state: NamespaceRevisionState,
    ) -> Result<(), SettingsFormError> {
        const LOC: &str = "harness-settings-form::revision::RevisionTracker::seed_entry";
        let entry_id = entry_id.into();
        validate_id(&entry_id, "entry_id", LOC)?;
        validate_id(&state.ns, "ns", LOC)?;
        if let Some(raw) = &state.raw {
            check_bytes("raw", raw.len(), MAX_STRING_BYTES, LOC)?;
        }
        let next_len = if self.revisions.contains_key(&entry_id) {
            self.revisions.len()
        } else {
            self.revisions.len().checked_add(1).ok_or_else(|| {
                SettingsFormError::limit_exceeded("namespaces", usize::MAX, MAX_NAMESPACES, LOC)
            })?
        };
        check_count("namespaces", next_len, MAX_NAMESPACES, LOC)?;
        self.revisions.insert(entry_id, state);
        Ok(())
    }

    /// Reconcile a snapshot of currently active entries, updating revisions and returning
    /// all `settings/document-updated` events (`settings/src/index.ts:297-335`).
    ///
    /// Transactional: if any entry fails validation, exceeds [`MAX_NAMESPACES`], or would
    /// overflow `u64::MAX` on revision increment, returns `Err` without mutating state.
    pub fn describe(
        &mut self,
        entries: &[DescribeEntryInput],
    ) -> Result<DescribeDecision, SettingsFormError> {
        const LOC: &str =
            "harness-settings-form::revision::RevisionTracker::describe (index.ts:297-335)";
        check_count("describe_entries", entries.len(), MAX_NAMESPACES, LOC)?;

        let mut next_revisions = self.revisions.clone();
        let mut active = BTreeSet::new();
        let mut descriptors = Vec::with_capacity(entries.len());
        let mut events = Vec::new();

        for item in entries {
            validate_id(&item.entry_id, "entry_id", LOC)?;
            validate_id(&item.ns, "ns", LOC)?;
            check_bytes("raw", item.raw.len(), MAX_STRING_BYTES, LOC)?;

            if !next_revisions.contains_key(&item.entry_id) {
                let next_total = next_revisions.len().checked_add(1).ok_or_else(|| {
                    SettingsFormError::limit_exceeded(
                        "namespaces",
                        usize::MAX,
                        MAX_NAMESPACES,
                        LOC,
                    )
                })?;
                check_count("namespaces", next_total, MAX_NAMESPACES, LOC)?;
            }

            active.insert(item.entry_id.clone());
            let auto_generate = item.auto_generate.unwrap_or(true);
            let previous = next_revisions.get(&item.entry_id).cloned();

            let (revision, should_emit) = match previous {
                None => (0u64, true),
                Some(prev) => {
                    let raw_changed = prev.raw.as_deref() != Some(item.raw.as_str());
                    let next_rev = if raw_changed {
                        prev.revision.checked_add(1).ok_or_else(|| {
                            SettingsFormError::new(
                                SettingsFormErrorCode::RevisionOverflow,
                                "revision < u64::MAX",
                                "revision=u64::MAX",
                                LOC,
                            )
                        })?
                    } else {
                        prev.revision
                    };
                    let emit = raw_changed || prev.auto_generate != auto_generate;
                    (next_rev, emit)
                }
            };

            next_revisions.insert(
                item.entry_id.clone(),
                NamespaceRevisionState {
                    raw: Some(item.raw.clone()),
                    revision,
                    ns: item.ns.clone(),
                    auto_generate,
                },
            );

            if should_emit {
                events.push(DocumentUpdatedEvent {
                    ns: item.ns.clone(),
                    revision,
                });
            }

            descriptors.push(DescribedEntryRevision {
                entry_id: item.entry_id.clone(),
                ns: item.ns.clone(),
                auto_generate,
                revision,
            });
        }

        // Disappeared entries: clear `raw`, increment revision by 1, emit once (`index.ts:327-333`).
        let disappeared_ids: Vec<String> = next_revisions
            .iter()
            .filter(|(id, state)| !active.contains(*id) && state.raw.is_some())
            .map(|(id, _)| id.clone())
            .collect();

        for id in disappeared_ids {
            if let Some(prev) = next_revisions.get_mut(&id) {
                let next_rev = prev.revision.checked_add(1).ok_or_else(|| {
                    SettingsFormError::new(
                        SettingsFormErrorCode::RevisionOverflow,
                        "revision < u64::MAX",
                        "revision=u64::MAX",
                        LOC,
                    )
                })?;
                prev.raw = None;
                prev.revision = next_rev;
                events.push(DocumentUpdatedEvent {
                    ns: prev.ns.clone(),
                    revision: next_rev,
                });
            }
        }

        self.revisions = next_revisions;
        Ok(DescribeDecision {
            descriptors,
            events,
        })
    }
}

fn validate_id(value: &str, field: &str, location: &'static str) -> Result<(), SettingsFormError> {
    if value.is_empty() {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::InvalidNamespace,
            format!("non-empty {field}"),
            format!("{field}_len=0"),
            location,
        ));
    }
    check_bytes(field, value.len(), MAX_KEY_BYTES, location)
}
