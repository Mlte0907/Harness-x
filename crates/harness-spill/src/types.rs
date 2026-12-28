//! Spill storage seam vocabulary, `SpillStore` trait, and spill-policy configuration/exec shapes.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/spill/spill/src/types.ts:1-80`
//!     (`SpillLocator`, `SpillOwner`, `SpillSource`, `SaveTextSpill`, `SpillRef`)
//!   - `upstream/dsh/packages/spill/spill/src/index.ts:1-49` (`SpillStore`, `spillStore` service name)
//!   - `upstream/dsh/packages/spill/spill-policy/src/types.ts:1-26` (`SpillPolicyExec`)
//!   - `upstream/dsh/packages/spill/spill-policy/src/index.ts:27-35,49-53`
//!     (`Config`, `name`, `inject`, `maxInlineTokens` non-negative safe integer validation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (branded `SpillLocator`, closed `SpillSource`)
//!   - `upstream/blood-guide/effects.txt:5-23` (storage injected via [`SpillStore`] trait; zero
//!     ambient FS/Net/Process/Env/Clock I/O)
//!   - `AGENTS.md` §6 (manual `Debug` redacts locators, retrieval hints, suggested names,
//!     content, session IDs, call IDs, and labels to byte lengths)

use std::fmt;
use std::str::FromStr;

use harness_types::{SessionId, ToolCallId};

use crate::error::{SpillError, SpillErrorCode};

/// Cordis service name registered by spill backends (`spill/src/index.ts:36`).
pub const SPILL_SERVICE_NAME: &str = "spillStore";

/// Cordis plugin name for spill-policy (`spill-policy/src/index.ts:33`).
pub const POLICY_PLUGIN_NAME: &str = "spill-policy";

/// Services injected by spill-policy (`spill-policy/src/index.ts:35`).
pub const POLICY_INJECT_SERVICES: [&str; 1] = ["tools"];

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`), enforced by JS `Number.isSafeInteger`
/// (`spill-policy/src/index.ts:51`, `notice.ts:29,36`).
pub const MAX_SAFE_JS_INTEGER: u64 = 9_007_199_254_740_991;

/// Maximum UTF-8 byte length for a [`SpillLocator`] (DoS cap).
pub const MAX_LOCATOR_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 byte length for a retrieval hint (DoS cap).
pub const MAX_RETRIEVAL_HINT_BYTES: usize = 4 * 1024;

/// Maximum UTF-8 byte length for a caller-suggested artifact name (DoS cap).
pub const MAX_SUGGESTED_NAME_BYTES: usize = 512;

/// Maximum UTF-8 byte length for a source label (DoS cap).
pub const MAX_LABEL_BYTES: usize = 512;

/// Maximum UTF-8 byte length for a tool name (DoS cap).
pub const MAX_TOOL_NAME_BYTES: usize = 256;

/// Maximum UTF-8 byte length of spilled text content accepted in pure logic (DoS cap, 64 MiB).
pub const MAX_SPILL_CONTENT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum content blocks accepted in one tool result (DoS cap).
pub const MAX_BLOCKS_PER_RESULT: usize = 4096;

/// Opaque model-facing handle for one spilled artifact (`spill/src/types.ts:18-27`).
///
/// Consumers render it alongside `retrieval_hint` and do not parse it.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpillLocator(String);

impl SpillLocator {
    /// Construct a validated branded [`SpillLocator`], rejecting empty or oversized values.
    pub fn new(raw: impl Into<String>) -> Result<Self, SpillError> {
        let value = raw.into();
        if value.is_empty() {
            return Err(SpillError::new(
                SpillErrorCode::InvalidLocator,
                "SpillLocator must be non-empty.",
                format!("1..={MAX_LOCATOR_BYTES} UTF-8 bytes"),
                "0 bytes",
                "harness-spill::types::SpillLocator::new (spill/src/types.ts:25)",
                "supply a non-empty opaque spill locator",
            ));
        }
        if value.len() > MAX_LOCATOR_BYTES {
            return Err(SpillError::new(
                SpillErrorCode::InvalidLocator,
                "SpillLocator exceeds maximum byte length.",
                format!("at most {MAX_LOCATOR_BYTES} bytes"),
                format!("{} bytes", value.len()),
                "harness-spill::types::SpillLocator::new (spill/src/types.ts:25)",
                "use a shorter opaque spill locator",
            ));
        }
        Ok(Self(value))
    }

    /// Borrow the underlying opaque locator string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the branded wrapper and return the owned `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for SpillLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpillLocator(<{} bytes>)", self.0.len())
    }
}

impl fmt::Display for SpillLocator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for SpillLocator {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for SpillLocator {
    type Err = SpillError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<String> for SpillLocator {
    type Error = SpillError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&str> for SpillLocator {
    type Error = SpillError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Save-time storage namespace for a spilled artifact (`spill/src/types.ts:36-38`).
#[derive(Clone, PartialEq, Eq)]
pub struct SpillOwner {
    /// Owning session header identity.
    pub session_id: SessionId,
}

impl fmt::Debug for SpillOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpillOwner")
            .field("session_id_bytes", &self.session_id.as_str().len())
            .finish()
    }
}

/// Descriptive producer of a spilled artifact; never used for access control
/// (`spill/src/types.ts:45-60`).
#[derive(Clone, PartialEq, Eq)]
pub enum SpillSource {
    /// Produced by a tool execution (`kind: 'tool'`).
    Tool {
        /// Tool whose result was spilled (e.g. `web_fetch`).
        tool_name: String,
        /// Model-issued call id the result belongs to.
        call_id: ToolCallId,
        /// Short human label for the artifact (e.g. `result` or `dispatch`).
        label: String,
    },
    /// Produced by a cross-session reference capture (`kind: 'session-reference'`).
    SessionReference {
        /// Session whose projected conversation was captured.
        session_id: SessionId,
        /// Host-provided label for the referenced session.
        label: String,
    },
}

impl SpillSource {
    /// Wire `kind` discriminator (`"tool"` or `"session-reference"`).
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Tool { .. } => "tool",
            Self::SessionReference { .. } => "session-reference",
        }
    }
}

impl fmt::Debug for SpillSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tool {
                tool_name,
                call_id,
                label,
            } => f
                .debug_struct("SpillSource::Tool")
                .field("tool_name_bytes", &tool_name.len())
                .field("call_id_bytes", &call_id.as_str().len())
                .field("label_bytes", &label.len())
                .finish(),
            Self::SessionReference { session_id, label } => f
                .debug_struct("SpillSource::SessionReference")
                .field("session_id_bytes", &session_id.as_str().len())
                .field("label_bytes", &label.len())
                .finish(),
        }
    }
}

/// One request to persist text to a spill artifact (`spill/src/types.ts:63-73`).
#[derive(Clone, PartialEq, Eq)]
pub struct SaveTextSpill {
    /// Owning session namespace.
    pub owner: SpillOwner,
    /// Descriptive artifact producer metadata.
    pub source: SpillSource,
    /// Caller-suggested base name (a hint, never a path).
    pub suggested_name: String,
    /// Complete UTF-8 text to persist verbatim.
    pub content: String,
}

impl SaveTextSpill {
    /// Validate structural bounds on a spill save request fail-closed.
    pub fn validate(&self) -> Result<(), SpillError> {
        if self.suggested_name.is_empty() || self.suggested_name.len() > MAX_SUGGESTED_NAME_BYTES {
            return Err(SpillError::new(
                SpillErrorCode::InvalidRequest,
                "SaveTextSpill suggested_name must be non-empty and bounded.",
                format!("1..={MAX_SUGGESTED_NAME_BYTES} bytes"),
                format!("{} bytes", self.suggested_name.len()),
                "harness-spill::types::SaveTextSpill::validate (spill/src/types.ts:70)",
                "provide a non-empty suggested artifact name within bounds",
            ));
        }
        if self.content.len() > MAX_SPILL_CONTENT_BYTES {
            return Err(SpillError::new(
                SpillErrorCode::LimitExceeded,
                "SaveTextSpill content exceeds maximum byte cap.",
                format!("at most {MAX_SPILL_CONTENT_BYTES} bytes"),
                format!("{} bytes", self.content.len()),
                "harness-spill::types::SaveTextSpill::validate (spill/src/types.ts:72)",
                "bound content length before calling save_text",
            ));
        }
        match &self.source {
            SpillSource::Tool {
                tool_name, label, ..
            } => {
                if tool_name.is_empty() || tool_name.len() > MAX_TOOL_NAME_BYTES {
                    return Err(SpillError::new(
                        SpillErrorCode::InvalidRequest,
                        "SpillSource::Tool tool_name must be non-empty and bounded.",
                        format!("1..={MAX_TOOL_NAME_BYTES} bytes"),
                        format!("{} bytes", tool_name.len()),
                        "harness-spill::types::SaveTextSpill::validate (spill/src/types.ts:48)",
                        "provide a valid tool name",
                    ));
                }
                if label.len() > MAX_LABEL_BYTES {
                    return Err(SpillError::new(
                        SpillErrorCode::InvalidRequest,
                        "SpillSource label exceeds maximum length.",
                        format!("at most {MAX_LABEL_BYTES} bytes"),
                        format!("{} bytes", label.len()),
                        "harness-spill::types::SaveTextSpill::validate (spill/src/types.ts:52)",
                        "provide a shorter artifact label",
                    ));
                }
            }
            SpillSource::SessionReference { label, .. } => {
                if label.len() > MAX_LABEL_BYTES {
                    return Err(SpillError::new(
                        SpillErrorCode::InvalidRequest,
                        "SpillSource label exceeds maximum length.",
                        format!("at most {MAX_LABEL_BYTES} bytes"),
                        format!("{} bytes", label.len()),
                        "harness-spill::types::SaveTextSpill::validate (spill/src/types.ts:58)",
                        "provide a shorter session-reference label",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for SaveTextSpill {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveTextSpill")
            .field("owner", &self.owner)
            .field("source", &self.source)
            .field("suggested_name_bytes", &self.suggested_name.len())
            .field("content_bytes", &self.content.len())
            .finish()
    }
}

/// A saved spill artifact: opaque locator, exact byte length, and retrieval guidance
/// (`spill/src/types.ts:76-80`).
#[derive(Clone, PartialEq, Eq)]
pub struct SpillRef {
    /// Backend-produced opaque handle.
    pub locator: SpillLocator,
    /// Exact UTF-8 byte length persisted.
    pub bytes: u64,
    /// Backend-specific retrieval guidance shown to the model.
    pub retrieval_hint: String,
}

impl SpillRef {
    /// Validate that `retrieval_hint` stays within structural DoS caps.
    pub fn validate(&self) -> Result<(), SpillError> {
        if self.retrieval_hint.len() > MAX_RETRIEVAL_HINT_BYTES {
            return Err(SpillError::new(
                SpillErrorCode::InvalidRequest,
                "SpillRef retrieval_hint exceeds maximum byte length.",
                format!("at most {MAX_RETRIEVAL_HINT_BYTES} bytes"),
                format!("{} bytes", self.retrieval_hint.len()),
                "harness-spill::types::SpillRef::validate (spill/src/types.ts:79)",
                "provide a concise retrieval hint",
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for SpillRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpillRef")
            .field("locator", &self.locator)
            .field("bytes", &self.bytes)
            .field("retrieval_hint_bytes", &self.retrieval_hint.len())
            .finish()
    }
}

/// Caller-injected spill storage seam mirroring DSH `SpillStore` (`spill/src/index.ts:34-47`).
pub trait SpillStore {
    /// Persist `input.content` verbatim to a session-scoped spill artifact.
    fn save_text(&mut self, input: &SaveTextSpill) -> Result<SpillRef, SpillError>;
}

/// Minimal structural view of a tool execution: the owning session header ID when present
/// (`spill-policy/src/types.ts:16-26`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SpillPolicyExec {
    /// Canonical session header ID of the owning agent, when present.
    pub session_id: Option<SessionId>,
}

impl fmt::Debug for SpillPolicyExec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpillPolicyExec")
            .field(
                "session_id_bytes",
                &self.session_id.as_ref().map(|id| id.as_str().len()),
            )
            .finish()
    }
}

/// Optional result-retention budget for `spill-policy` (`spill-policy/src/index.ts:27-30,49-53`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpillPolicyConfig {
    /// Maximum estimated tokens in a retained result; `None` disables retention.
    pub max_inline_tokens: Option<u64>,
}

impl SpillPolicyConfig {
    /// Construct and validate a [`SpillPolicyConfig`] from an untrusted `Option<f64>`, matching
    /// JS `Number.isSafeInteger(cap) && cap >= 0` (`spill-policy/src/index.ts:50-53`).
    pub fn from_raw(max_inline_tokens: Option<f64>) -> Result<Self, SpillError> {
        match max_inline_tokens {
            None => Ok(Self {
                max_inline_tokens: None,
            }),
            Some(cap) => {
                if !cap.is_finite()
                    || cap < 0.0
                    || cap.fract() != 0.0
                    || cap > (MAX_SAFE_JS_INTEGER as f64)
                {
                    return Err(SpillError::new(
                        SpillErrorCode::InvalidConfig,
                        "spill-policy: maxInlineTokens must be a non-negative integer",
                        format!("finite integer in 0..={MAX_SAFE_JS_INTEGER}"),
                        format!("{cap}"),
                        "harness-spill::types::SpillPolicyConfig::from_raw (spill-policy/src/index.ts:51)",
                        "set maxInlineTokens to a non-negative integer or omit it to disable retention",
                    ));
                }
                Ok(Self {
                    max_inline_tokens: Some(cap as u64),
                })
            }
        }
    }

    /// Construct from an explicit `u64`, checking against [`MAX_SAFE_JS_INTEGER`].
    pub fn new(max_inline_tokens: Option<u64>) -> Result<Self, SpillError> {
        if let Some(cap) = max_inline_tokens {
            if cap > MAX_SAFE_JS_INTEGER {
                return Err(SpillError::new(
                    SpillErrorCode::InvalidConfig,
                    "spill-policy: maxInlineTokens must be a non-negative safe integer",
                    format!("integer in 0..={MAX_SAFE_JS_INTEGER}"),
                    format!("{cap}"),
                    "harness-spill::types::SpillPolicyConfig::new (spill-policy/src/index.ts:51)",
                    "set maxInlineTokens <= MAX_SAFE_JS_INTEGER",
                ));
            }
        }
        Ok(Self { max_inline_tokens })
    }

    /// Whether result retention is enabled (`max_inline_tokens.is_some()`).
    pub const fn is_enabled(&self) -> bool {
        self.max_inline_tokens.is_some()
    }
}
