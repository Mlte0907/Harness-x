//! Injected corpus snapshot types, validation, and live-session content
//! fingerprinting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:122-145`
//!     (`ObservedSession`, `ObservedPersistedSession`, `Observation`)
//!   - `upstream/dsh/packages/session-query/session-query-sqlite/src/index.ts:868-899`
//!     (`observeSession` SHA-256 fingerprint, `materializePersistenceSnapshots`
//!     duplicate-id & revision checks)
//!   - `upstream/dsh/packages/core/session/src/types.ts:93`
//!     (`SESSION_FORMAT_VERSION = 4`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3
//!     (caller-injected corpus snapshots replace ambient live/persistence
//!     discovery until Cordis session/persistence services land)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 session/document/text
//!     bounds, checked arithmetic, redacted `Debug` never printing document text
//!     or `cwd`)

use std::collections::BTreeMap;
use std::fmt;

use harness_session_query::{
    assert_session_headers_compatible, SessionEventSearchDocument, SessionHeader,
    SessionQueryError, SessionQueryErrorCode, MAX_ITEMS_PER_CALL, MAX_TEXT_BYTES,
};
use harness_types::SessionId;

use crate::cursor::Sha256;
use crate::error::index_failed;
use crate::schema::MAX_PATH_BYTES;

/// Logical session format version stamped in SQLite session header rows
/// (`upstream/dsh/packages/core/session/src/types.ts:93`).
pub const SESSION_FORMAT_VERSION: i64 = 4;

/// Bar v2 cap on sessions per source (`persisted` or `live`) in one snapshot.
pub const MAX_SESSIONS_PER_SNAPSHOT: usize = 4_096;

/// Bar v2 cap on searchable event documents per session.
pub const MAX_DOCUMENTS_PER_SESSION: usize = MAX_ITEMS_PER_CALL;

/// Bar v2 cap on total searchable documents across one [`CorpusSnapshot`].
pub const MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT: usize = 131_072;

/// Bar v2 cap on UTF-8 bytes in a persisted session `revision` or
/// `persistence_identity` tag.
pub const MAX_REVISION_BYTES: usize = 512;

/// Bar v2 cap on UTF-8 bytes in an event `event_type` discriminant.
pub const MAX_EVENT_TYPE_BYTES: usize = 256;

/// Bar v2 cap on UTF-8 bytes in an optional `agent_preset` name.
pub const MAX_AGENT_PRESET_BYTES: usize = 256;

/// One caller-injected persisted session snapshot (`index.ts:130-134,884-899`).
///
/// `Debug` redacts `header.cwd`, `revision`, and all document text.
#[derive(Clone, PartialEq, Eq)]
pub struct PersistedSessionSnapshot {
    /// Detached session header.
    pub header: SessionHeader,
    /// Opaque persistence revision token used for incremental skip-on-unchanged
    /// reconciliation (`index.ts:488-491`).
    pub revision: String,
    /// Exact fork-inherited prefix event count (stored in `seed_length` when
    /// `header.is_seeded` is `true`, `index.ts:792`).
    pub inherited_event_count: i64,
    /// Optional agent preset identifier stored in `persisted_sessions.agent_preset`.
    pub agent_preset: Option<String>,
    /// Extracted searchable event documents for this session.
    pub documents: Vec<SessionEventSearchDocument>,
}

impl PersistedSessionSnapshot {
    /// Construct a persisted session snapshot with default `inherited_event_count = 0`
    /// and `agent_preset = None`.
    pub fn new(
        header: SessionHeader,
        revision: impl Into<String>,
        documents: Vec<SessionEventSearchDocument>,
    ) -> Self {
        Self {
            header,
            revision: revision.into(),
            inherited_event_count: 0,
            agent_preset: None,
            documents,
        }
    }

    /// Set the fork-inherited prefix event count (`index.ts:792`).
    pub fn with_inherited_event_count(mut self, count: i64) -> Self {
        self.inherited_event_count = count;
        self
    }

    /// Set the optional `agent_preset` header column (`index.ts:794`).
    pub fn with_agent_preset(mut self, preset: impl Into<String>) -> Self {
        self.agent_preset = Some(preset.into());
        self
    }
}

impl fmt::Debug for PersistedSessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistedSessionSnapshot")
            .field("header", &self.header)
            .field("revision_len", &self.revision.len())
            .field("inherited_event_count", &self.inherited_event_count)
            .field("has_agent_preset", &self.agent_preset.is_some())
            .field("documents_len", &self.documents.len())
            .finish()
    }
}

/// One caller-injected live session snapshot (`index.ts:123-128,868-882`).
///
/// `Debug` redacts `header.cwd` and all document text.
#[derive(Clone, PartialEq, Eq)]
pub struct LiveSessionSnapshot {
    /// Detached session header.
    pub header: SessionHeader,
    /// Exact fork-inherited prefix event count (stored in `seed_length` when
    /// `header.is_seeded` is `true`).
    pub inherited_event_count: i64,
    /// Optional agent preset identifier stored in `temp.live_sessions.agent_preset`.
    pub agent_preset: Option<String>,
    /// Extracted searchable event documents for this live session.
    pub documents: Vec<SessionEventSearchDocument>,
}

impl LiveSessionSnapshot {
    /// Construct a live session snapshot with default `inherited_event_count = 0`
    /// and `agent_preset = None`.
    pub fn new(header: SessionHeader, documents: Vec<SessionEventSearchDocument>) -> Self {
        Self {
            header,
            inherited_event_count: 0,
            agent_preset: None,
            documents,
        }
    }

    /// Set the fork-inherited prefix event count (`index.ts:792`).
    pub fn with_inherited_event_count(mut self, count: i64) -> Self {
        self.inherited_event_count = count;
        self
    }

    /// Set the optional `agent_preset` header column (`index.ts:794`).
    pub fn with_agent_preset(mut self, preset: impl Into<String>) -> Self {
        self.agent_preset = Some(preset.into());
        self
    }

    /// Compute the deterministic SHA-256 base64url content fingerprint matching
    /// `index.ts:878-880` for incremental live-session diffing.
    pub(crate) fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        h.update_len_prefixed(self.header.id.as_str().as_bytes());
        h.update(&self.header.created_at.to_be_bytes());
        match &self.header.cwd {
            Some(cwd) => {
                h.update(&[1]);
                h.update_len_prefixed(cwd.as_bytes());
            }
            None => h.update(&[0]),
        }
        match &self.header.parent_session {
            Some(parent) => {
                h.update(&[1]);
                h.update_len_prefixed(parent.as_str().as_bytes());
            }
            None => h.update(&[0]),
        }
        h.update(&[u8::from(self.header.is_seeded)]);
        h.update(&self.inherited_event_count.to_be_bytes());
        match self.header.delegation_depth {
            Some(depth) => {
                h.update(&[1]);
                h.update(&depth.to_be_bytes());
            }
            None => h.update(&[0]),
        }
        match &self.agent_preset {
            Some(preset) => {
                h.update(&[1]);
                h.update_len_prefixed(preset.as_bytes());
            }
            None => h.update(&[0]),
        }
        h.update(&(self.documents.len() as u64).to_be_bytes());
        for doc in &self.documents {
            h.update_len_prefixed(doc.session_id.as_str().as_bytes());
            h.update(&doc.seq.to_be_bytes());
            h.update_len_prefixed(doc.event_type.as_bytes());
            h.update(&doc.time.to_be_bytes());
            h.update_len_prefixed(doc.surface.as_str().as_bytes());
            h.update_len_prefixed(doc.text.as_bytes());
        }
        h.finalize_base64url()
    }
}

impl fmt::Debug for LiveSessionSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSessionSnapshot")
            .field("header", &self.header)
            .field("inherited_event_count", &self.inherited_event_count)
            .field("has_agent_preset", &self.agent_preset.is_some())
            .field("documents_len", &self.documents.len())
            .finish()
    }
}

/// Complete live-preferred corpus snapshot injected into
/// [`crate::SqliteSessionQueryEngine::reconcile_corpus`] (`index.ts:141-145`).
///
/// - `persisted: Some(entries)` marks persistence visible and reconciles
///   `persisted_sessions`/`persisted_docs` incrementally by `revision` (deleting
///   rows absent from `entries`).
/// - `persisted: None` models an absent `sessionPersistence` service
///   (`index.ts:414-419`): on-disk `persisted_sessions` are preserved untouched
///   but hidden from queries while persistence is detached.
/// - `live` reconciles `temp.live_sessions`/`temp.live_docs` incrementally by
///   content fingerprint and shadows persisted rows for the same `SessionId`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CorpusSnapshot {
    /// Persisted sessions when persistence is attached, or `None` when detached.
    pub persisted: Option<Vec<PersistedSessionSnapshot>>,
    /// Optional opaque identity of the persistence source (changing it bumps
    /// `persistence_epoch` and `global_generation`, and forces re-indexing even
    /// if a revision token repeats across different backends, `index.ts:427,487`).
    pub persistence_identity: Option<String>,
    /// Live in-memory sessions (always preferred over persisted on id overlap).
    pub live: Vec<LiveSessionSnapshot>,
}

impl CorpusSnapshot {
    /// Build a snapshot with persistence attached and the given persisted/live entries.
    pub fn with_persisted_and_live(
        persisted: Vec<PersistedSessionSnapshot>,
        live: Vec<LiveSessionSnapshot>,
    ) -> Self {
        Self {
            persisted: Some(persisted),
            persistence_identity: None,
            live,
        }
    }

    /// Build a live-only snapshot with persistence detached (`persisted: None`).
    pub fn live_only(live: Vec<LiveSessionSnapshot>) -> Self {
        Self {
            persisted: None,
            persistence_identity: None,
            live,
        }
    }

    /// Attach an explicit persistence source identity tag.
    pub fn with_persistence_identity(mut self, identity: impl Into<String>) -> Self {
        self.persistence_identity = Some(identity.into());
        self
    }
}

impl fmt::Debug for CorpusSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CorpusSnapshot")
            .field("persisted_len", &self.persisted.as_ref().map(Vec::len))
            .field(
                "persistence_identity_len",
                &self.persistence_identity.as_ref().map(String::len),
            )
            .field("live_len", &self.live.len())
            .finish()
    }
}

/// Summary returned by [`crate::SqliteSessionQueryEngine::reconcile_corpus`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileReport {
    /// Number of persisted sessions written/replaced in SQLite.
    pub persisted_upserted: usize,
    /// Number of persisted sessions deleted from SQLite.
    pub persisted_deleted: usize,
    /// Number of live sessions written/replaced in `temp.live_sessions`.
    pub live_upserted: usize,
    /// Number of live sessions deleted from `temp.live_sessions`.
    pub live_deleted: usize,
    /// Resulting engine global generation after reconciliation.
    pub global_generation: i64,
}

pub(crate) struct ValidatedCorpus<'a> {
    pub(crate) persisted: Option<BTreeMap<&'a str, &'a PersistedSessionSnapshot>>,
    pub(crate) live: BTreeMap<&'a str, (&'a LiveSessionSnapshot, String)>,
}

/// Validate Bar v2 limits, uniqueness, document/header consistency, and
/// live/persisted header compatibility before touching SQLite.
pub(crate) fn validate_corpus<'a>(
    snapshot: &'a CorpusSnapshot,
) -> Result<ValidatedCorpus<'a>, SessionQueryError> {
    const LOC: &str =
        "harness-session-query-sqlite::corpus::validate_corpus (index.ts:476-530,884-899)";
    if let Some(ref ident) = snapshot.persistence_identity {
        if ident.is_empty() || ident.len() > MAX_REVISION_BYTES {
            return Err(index_failed(
                format!(
                    "persistence_identity must be 1..={MAX_REVISION_BYTES} bytes (len={})",
                    ident.len()
                ),
                LOC,
                "supply a bounded non-empty persistence_identity tag",
            ));
        }
    }

    let mut total_docs: usize = 0;

    let persisted = match &snapshot.persisted {
        None => None,
        Some(entries) => {
            if entries.len() > MAX_SESSIONS_PER_SNAPSHOT {
                return Err(index_failed(
                    format!(
                        "persisted snapshot exceeds {MAX_SESSIONS_PER_SNAPSHOT}-session limit (count={})",
                        entries.len()
                    ),
                    LOC,
                    "bound persisted sessions per snapshot within MAX_SESSIONS_PER_SNAPSHOT",
                ));
            }
            let mut map = BTreeMap::new();
            for entry in entries {
                if entry.revision.is_empty() || entry.revision.len() > MAX_REVISION_BYTES {
                    return Err(SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryPersistenceFailed,
                        format!(
                            "persisted session revision must be 1..={MAX_REVISION_BYTES} bytes (len={})",
                            entry.revision.len()
                        ),
                        LOC,
                        "provide a non-empty bounded revision string for every persisted session",
                    ));
                }
                validate_header_and_docs(
                    &entry.header,
                    entry.inherited_event_count,
                    entry.agent_preset.as_deref(),
                    &entry.documents,
                    &mut total_docs,
                    LOC,
                )?;
                if map.insert(entry.header.id.as_str(), entry).is_some() {
                    return Err(SessionQueryError::new(
                        SessionQueryErrorCode::SessionQueryPersistenceFailed,
                        "persistence snapshot listed duplicate session id",
                        LOC,
                        "deduplicate persisted session entries by SessionId before reconciling",
                    ));
                }
            }
            Some(map)
        }
    };

    if snapshot.live.len() > MAX_SESSIONS_PER_SNAPSHOT {
        return Err(index_failed(
            format!(
                "live snapshot exceeds {MAX_SESSIONS_PER_SNAPSHOT}-session limit (count={})",
                snapshot.live.len()
            ),
            LOC,
            "bound live sessions per snapshot within MAX_SESSIONS_PER_SNAPSHOT",
        ));
    }

    let mut live = BTreeMap::new();
    for entry in &snapshot.live {
        validate_header_and_docs(
            &entry.header,
            entry.inherited_event_count,
            entry.agent_preset.as_deref(),
            &entry.documents,
            &mut total_docs,
            LOC,
        )?;
        if let Some(ref persisted_map) = persisted {
            if let Some(durable) = persisted_map.get(entry.header.id.as_str()) {
                assert_session_headers_compatible(&entry.header, &durable.header)?;
            }
        }
        let fp = entry.fingerprint();
        if live.insert(entry.header.id.as_str(), (entry, fp)).is_some() {
            return Err(index_failed(
                "live snapshot listed duplicate session id",
                LOC,
                "deduplicate live session entries by SessionId before reconciling",
            ));
        }
    }

    Ok(ValidatedCorpus { persisted, live })
}

fn validate_header_and_docs(
    header: &SessionHeader,
    inherited_event_count: i64,
    agent_preset: Option<&str>,
    documents: &[SessionEventSearchDocument],
    total_docs: &mut usize,
    location: &'static str,
) -> Result<(), SessionQueryError> {
    if inherited_event_count < 0 {
        return Err(index_failed(
            "inherited_event_count must be non-negative",
            location,
            "supply a non-negative inherited_event_count",
        ));
    }
    if let Some(ref cwd) = header.cwd {
        if cwd.len() > MAX_PATH_BYTES {
            return Err(index_failed(
                format!("session header cwd exceeds {MAX_PATH_BYTES}-byte limit (len={})", cwd.len()),
                location,
                "bound session header cwd within MAX_PATH_BYTES",
            ));
        }
    }
    if let Some(preset) = agent_preset {
        if preset.len() > MAX_AGENT_PRESET_BYTES {
            return Err(index_failed(
                format!(
                    "agent_preset exceeds {MAX_AGENT_PRESET_BYTES}-byte limit (len={})",
                    preset.len()
                ),
                location,
                "bound agent_preset within MAX_AGENT_PRESET_BYTES",
            ));
        }
    }
    if documents.len() > MAX_DOCUMENTS_PER_SESSION {
        return Err(index_failed(
            format!(
                "session document count exceeds {MAX_DOCUMENTS_PER_SESSION} limit (count={})",
                documents.len()
            ),
            location,
            "bound documents per session within MAX_DOCUMENTS_PER_SESSION",
        ));
    }
    let next_total = total_docs
        .checked_add(documents.len())
        .ok_or_else(|| index_failed("snapshot document count overflow", location, "reduce snapshot size"))?;
    if next_total > MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT {
        return Err(index_failed(
            format!(
                "total snapshot documents exceed {MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT} limit (count={next_total})"
            ),
            location,
            "bound total documents per snapshot within MAX_TOTAL_DOCUMENTS_PER_SNAPSHOT",
        ));
    }
    *total_docs = next_total;

    for doc in documents {
        if doc.session_id != header.id {
            return Err(index_failed(
                "document session_id does not match owning session header id",
                location,
                "ensure every SessionEventSearchDocument belongs to its parent session header",
            ));
        }
        if doc.seq < 0 {
            return Err(index_failed(
                "document seq must be non-negative",
                location,
                "supply non-negative monotonic event seq values",
            ));
        }
        if doc.event_type.is_empty() || doc.event_type.len() > MAX_EVENT_TYPE_BYTES {
            return Err(index_failed(
                format!(
                    "document event_type must be 1..={MAX_EVENT_TYPE_BYTES} bytes (len={})",
                    doc.event_type.len()
                ),
                location,
                "supply a bounded non-empty event_type string",
            ));
        }
        if doc.text.len() > MAX_TEXT_BYTES {
            return Err(index_failed(
                format!(
                    "document text exceeds {MAX_TEXT_BYTES}-byte limit (len={})",
                    doc.text.len()
                ),
                location,
                "bound extracted event document text within MAX_TEXT_BYTES",
            ));
        }
    }
    Ok(())
}

/// Ensure a session id read back from SQLite is non-empty.
pub(crate) fn parse_session_id_column(
    raw: String,
    location: &'static str,
) -> Result<SessionId, SessionQueryError> {
    SessionId::new(raw).map_err(|_| {
        index_failed(
            "corrupted empty session_id in derived search index",
            location,
            "reset or rebuild the derived search index",
        )
    })
}
