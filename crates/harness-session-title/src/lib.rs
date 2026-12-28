//! `harness-session-title` — Pure-`std` DeepSeek session-title pure logic:
//! terminal-safe normalization, UTF-8 byte truncation, deterministic fallback,
//! and the last-wins title fold.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/session/session-title/src/normalize.ts:1-74`
//!     (OSC/CSI/ESC/control/directional stripping, `truncateTitleUtf8`,
//!     `normalizeSessionTitle`, `fallbackSessionTitle`)
//!   - `upstream/dsh/packages/session/session-title/src/types.ts:90-162`
//!     (provider id, model identity, source, event data, snapshot, input state)
//!   - `upstream/dsh/packages/session/session-title/src/index.ts:296-342`
//!     (`title`/`titleSnapshot` projections, `foldSessionTitle` last-wins)
//!   - `upstream/dsh/packages/session/session-title/src/index.ts:347-377`
//!     (config limits; `fallbackMaxBytes <= maxTitleBytes`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero IO)
//!   - `upstream/blood-guide/traps.txt:19-28` (input byte cap before scanning,
//!     checked limits, zero panics; upstream throws on non-positive limits,
//!     here a structured five-field error per `AGENTS.md` §6)
//!   - Title text never enters `Debug` (length only).
//! - **Known differences** (`docs/tasks/M2-batch25.yaml`): provider/service/
//!   persistence wiring deferred to the host batch. JS `\s` and Rust
//!   `char::is_whitespace` differ on a few code points (e.g. U+FEFF is stripped
//!   as a directional control here exactly as upstream). Inputs are scanned
//!   only up to [`MAX_TITLE_INPUT_BYTES`] (Bar v2); upstream scans whole strings.
//! - Authored by Muse under the batch25 quota-degradation rule (agy quota
//!   exhausted; see `docs/tasks/M2-batch25.yaml` review_record).

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

/// Projection key for the plain title string (`types.ts:160`, `index.ts:297`).
pub const PROJECTION_KEY: &str = "title";
/// Projection state version (`index.ts:298`).
pub const STATE_VERSION: u32 = 1;
/// Bar v2 cap on bytes scanned from one untrusted title input.
pub const MAX_TITLE_INPUT_BYTES: usize = 65_536;
/// Bar v2 cap on message seqs retained in one snapshot.
pub const MAX_MESSAGE_SEQS: usize = 1024;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error codes for this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionTitleErrorCode {
    /// A byte/word limit was zero (`normalize.ts:15-19` throws upstream).
    InvalidLimit,
    /// `fallbackMaxBytes > maxTitleBytes` (`index.ts:373-375`).
    InvalidConfig,
}

impl SessionTitleErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidLimit => "INVALID_LIMIT",
            Self::InvalidConfig => "INVALID_CONFIG",
        }
    }
    /// Parse a wire error code string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "INVALID_LIMIT" => Some(Self::InvalidLimit),
            "INVALID_CONFIG" => Some(Self::InvalidConfig),
            _ => None,
        }
    }
}

/// Structured five-field error (`AGENTS.md` §6); never carries title text.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTitleError {
    /// Machine-routable failure class.
    pub code: SessionTitleErrorCode,
    /// Redacted summary message.
    pub message: String,
    /// Expected precondition.
    pub expected: String,
    /// Observed failure summary (limit values only).
    pub found: String,
    /// Provenance location.
    pub location: &'static str,
    /// Remediation hint.
    pub fix_hint: &'static str,
}

impl SessionTitleError {
    fn new(
        code: SessionTitleErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            message: code.as_str().to_string(),
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: "pass a positive limit within the documented bounds",
        }
    }
    /// Convert into a workspace-standard [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            ErrorCode::InvalidInput,
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for SessionTitleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTitleError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for SessionTitleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: expected {}, found {}", self.code.as_str(), self.expected, self.found)
    }
}

impl std::error::Error for SessionTitleError {}

fn assert_positive(name: &str, value: usize, location: &'static str) -> Result<(), SessionTitleError> {
    if value == 0 {
        return Err(SessionTitleError::new(
            SessionTitleErrorCode::InvalidLimit,
            format!("{name} must be a positive integer"),
            format!("{name}=0"),
            location,
        ));
    }
    Ok(())
}

/// Strip OSC/CSI/ESC/control/directional sequences (`normalize.ts:3-12,22-31`)
/// and collapse whitespace to one trimmed line. Manual scanner equivalent to
/// the upstream regex chain, applied in the same order of precedence.
fn clean_title_text(input: &str) -> String {
    // Bar v2: bound the scan; cut on a char boundary.
    let mut end = input.len().min(MAX_TITLE_INPUT_BYTES);
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    let chars: Vec<char> = input[..end].chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        // OSC: ESC ] or U+009D, until BEL, ESC \, or end (unterminated tail too).
        if (c == '\u{1b}' && chars.get(i + 1) == Some(&']')) || c == '\u{9d}' {
            i += if c == '\u{1b}' { 2 } else { 1 };
            while i < chars.len() {
                if chars[i] == '\u{7}' {
                    i += 1;
                    break;
                }
                if chars[i] == '\u{1b}' && chars.get(i + 1) == Some(&'\\') {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // CSI: ESC [ or U+009B, params 0x30-0x3F, intermediates 0x20-0x2F, final 0x40-0x7E.
        if (c == '\u{1b}' && chars.get(i + 1) == Some(&'[')) || c == '\u{9b}' {
            let mut j = i + if c == '\u{1b}' { 2 } else { 1 };
            while j < chars.len() && ('\u{30}'..='\u{3f}').contains(&chars[j]) {
                j += 1;
            }
            while j < chars.len() && ('\u{20}'..='\u{2f}').contains(&chars[j]) {
                j += 1;
            }
            if j < chars.len() && ('\u{40}'..='\u{7e}').contains(&chars[j]) {
                i = j + 1;
                continue;
            }
            // Not a complete CSI: fall through to ESC/control handling below.
        }
        // Two-byte ESC sequences: ESC + @.._ (`normalize.ts:8`).
        if c == '\u{1b}' {
            if let Some(next) = chars.get(i + 1) {
                if ('@'..='_').contains(next) {
                    i += 2;
                    continue;
                }
            }
            // Lone ESC is a C0 control: dropped by the control rule.
            i += 1;
            continue;
        }
        // Non-whitespace C0/C1 controls (`normalize.ts:10`); \t \n \v \f \r and
        // space survive to whitespace collapsing (\v \f are \s upstream but in
        // the control class too — upstream removes them first; mirror that).
        if matches!(c, '\u{0}'..='\u{8}' | '\u{b}' | '\u{c}' | '\u{e}'..='\u{1f}' | '\u{7f}'..='\u{9f}') {
            i += 1;
            continue;
        }
        // Directional/invisible controls (`normalize.ts:12`).
        if matches!(
            c,
            '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206f}' | '\u{feff}'
        ) {
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
    // Collapse whitespace runs to one space and trim (`normalize.ts:29-30`).
    let mut collapsed = String::with_capacity(out.len());
    let mut pending_space = false;
    for c in out.chars() {
        if c.is_whitespace() {
            pending_space = !collapsed.is_empty();
        } else {
            if pending_space {
                collapsed.push(' ');
                pending_space = false;
            }
            collapsed.push(c);
        }
    }
    collapsed
}

/// Truncate to a UTF-8 byte budget without splitting a code point
/// (`normalize.ts:39-51`).
pub fn truncate_title_utf8(input: &str, max_bytes: usize) -> Result<String, SessionTitleError> {
    assert_positive("maxBytes", max_bytes, "harness-session-title::truncate_title_utf8 (normalize.ts:40)")?;
    if input.len() <= max_bytes {
        return Ok(input.to_string());
    }
    let mut used = 0usize;
    let mut output = String::new();
    for character in input.chars() {
        let bytes = character.len_utf8();
        if used.saturating_add(bytes) > max_bytes {
            break;
        }
        output.push(character);
        used += bytes;
    }
    Ok(output)
}

/// Normalize one accepted session title within its byte budget
/// (`normalize.ts:59-61`); possibly empty after sanitization.
pub fn normalize_session_title(input: &str, max_bytes: usize) -> Result<String, SessionTitleError> {
    Ok(truncate_title_utf8(&clean_title_text(input), max_bytes)?
        .trim_end()
        .to_string())
}

/// Derive the deterministic first-prompt fallback (`normalize.ts:70-74`):
/// leading `max_words` whitespace-delimited words within `max_bytes`.
pub fn fallback_session_title(
    input: &str,
    max_words: usize,
    max_bytes: usize,
) -> Result<String, SessionTitleError> {
    assert_positive("maxWords", max_words, "harness-session-title::fallback_session_title (normalize.ts:71)")?;
    let cleaned = clean_title_text(input);
    let words: Vec<&str> = cleaned
        .split(' ')
        .filter(|word| !word.is_empty())
        .take(max_words)
        .collect();
    Ok(truncate_title_utf8(&words.join(" "), max_bytes)?
        .trim_end()
        .to_string())
}

/// Required deterministic fallback and accepted-title limits (`index.ts:56-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTitleConfig {
    /// Maximum whitespace-delimited words in the built-in fallback.
    pub fallback_max_words: usize,
    /// Maximum UTF-8 bytes in the built-in fallback.
    pub fallback_max_bytes: usize,
    /// Maximum UTF-8 bytes in any accepted title.
    pub max_title_bytes: usize,
}

impl SessionTitleConfig {
    /// Validate limits (`index.ts:370-375`).
    pub fn validate(self) -> Result<Self, SessionTitleError> {
        assert_positive("fallbackMaxWords", self.fallback_max_words, "harness-session-title::config (index.ts:370)")?;
        assert_positive("fallbackMaxBytes", self.fallback_max_bytes, "harness-session-title::config (index.ts:371)")?;
        assert_positive("maxTitleBytes", self.max_title_bytes, "harness-session-title::config (index.ts:372)")?;
        if self.fallback_max_bytes > self.max_title_bytes {
            return Err(SessionTitleError::new(
                SessionTitleErrorCode::InvalidConfig,
                "fallbackMaxBytes must not exceed maxTitleBytes",
                format!(
                    "fallbackMaxBytes={} maxTitleBytes={}",
                    self.fallback_max_bytes, self.max_title_bytes
                ),
                "harness-session-title::config (index.ts:373-375)",
            ));
        }
        Ok(self)
    }
}

/// Exact auxiliary model route that produced a title (`types.ts:94-99`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTitleModelIdentity {
    /// Registered LLM provider route.
    pub provider: String,
    /// Provider model id.
    pub model: String,
}

impl fmt::Debug for SessionTitleModelIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTitleModelIdentity")
            .field("provider_len", &self.provider.len())
            .field("model_len", &self.model.len())
            .finish()
    }
}

/// Durable ownership record for an accepted title (`types.ts:102-112`).
#[derive(Clone, PartialEq, Eq)]
pub enum SessionTitleSource {
    /// Built-in deterministic fallback.
    Fallback,
    /// Registered provider (id is the branded `SessionTitleProviderId`).
    Provider {
        provider: String,
        model: Option<SessionTitleModelIdentity>,
    },
    /// Explicit user rename: pins the title, automatic generation stops.
    User,
}

impl fmt::Debug for SessionTitleSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fallback => write!(f, "Fallback"),
            Self::User => write!(f, "User"),
            Self::Provider { provider, model } => f
                .debug_struct("Provider")
                .field("provider_len", &provider.len())
                .field("model", model)
                .finish(),
        }
    }
}

/// Payload of the log-only `session/title` event (`types.ts:115-122`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTitleEventData {
    /// Normalized non-empty title text.
    pub title: String,
    /// Exact human `user/message` seqs used; empty for a user rename.
    pub message_seqs: Vec<u64>,
    /// Who supplied the title.
    pub source: SessionTitleSource,
}

impl fmt::Debug for SessionTitleEventData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTitleEventData")
            .field("title_len", &self.title.len())
            .field("message_seqs", &self.message_seqs.len())
            .field("source", &self.source)
            .finish()
    }
}

/// Latest folded title plus envelope facts (`types.ts:125-130`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTitleSnapshot {
    /// Event payload.
    pub data: SessionTitleEventData,
    /// Seq of the latest `session/title` event.
    pub event_seq: u64,
    /// Timestamp (epoch ms, caller-injected) of the latest event.
    pub updated_at: u64,
}

impl fmt::Debug for SessionTitleSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTitleSnapshot")
            .field("data", &self.data)
            .field("event_seq", &self.event_seq)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// One `session/title` log entry as fold input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TitleLogEvent {
    /// Event seq.
    pub seq: u64,
    /// Event time, epoch ms.
    pub time: u64,
    /// Title payload.
    pub data: SessionTitleEventData,
}

fn snapshot_from(event: &TitleLogEvent) -> SessionTitleSnapshot {
    let mut data = event.data.clone();
    data.message_seqs.truncate(MAX_MESSAGE_SEQS);
    SessionTitleSnapshot {
        data,
        event_seq: event.seq,
        updated_at: event.time,
    }
}

/// Fold the latest logged title, last-wins (`index.ts:332-342`).
pub fn fold_session_title(events: &[TitleLogEvent]) -> Option<SessionTitleSnapshot> {
    events.last().map(snapshot_from)
}

/// Incremental `title` projection fold (`index.ts:296-325`): apply one
/// optional title event to the standing snapshot.
pub fn apply_title_event(
    state: Option<SessionTitleSnapshot>,
    event: Option<&TitleLogEvent>,
) -> Option<SessionTitleSnapshot> {
    match event {
        Some(event) => Some(snapshot_from(event)),
        None => state,
    }
}

/// One eligible human text message exposed to title providers (`types.ts:136-141`).
#[derive(Clone, PartialEq, Eq)]
pub struct SessionTitleUserMessage {
    /// Source `user/message` event seq.
    pub seq: u64,
    /// Exact concatenated text-block content.
    pub text: String,
}

impl fmt::Debug for SessionTitleUserMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTitleUserMessage")
            .field("seq", &self.seq)
            .field("text_len", &self.text.len())
            .finish()
    }
}

/// Eligible title input as a bounded aggregate (`types.ts:144-151`,
/// fold `index.ts:423-431`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TitleInputState {
    /// Oldest eligible message, if any.
    pub first: Option<SessionTitleUserMessage>,
    /// Total eligible messages folded so far.
    pub count: u64,
    /// Seq of the newest eligible message, if any.
    pub last_seq: Option<u64>,
}

impl TitleInputState {
    /// Fold one eligible message; returns `true` (state always advances).
    pub fn apply(&mut self, message: SessionTitleUserMessage) -> bool {
        self.last_seq = Some(message.seq);
        if self.first.is_none() {
            self.first = Some(message);
        }
        self.count = self.count.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_escapes_controls_and_collapses_space() {
        assert_eq!(
            normalize_session_title("\u{1b}[31mHello\u{1b}[0m   \n\t world\u{200e}", 100).unwrap(),
            "Hello world"
        );
        assert_eq!(
            normalize_session_title("\u{1b}]8;;https://example.invalid\u{7}Link\u{1b}]8;;\u{7}", 100)
                .unwrap(),
            "Link"
        );
        // Unterminated OSC tail is stripped whole.
        assert_eq!(normalize_session_title("Keep\u{1b}]0;title", 100).unwrap(), "Keep");
        assert_eq!(normalize_session_title("\u{0}\u{7f}\u{feff}", 100).unwrap(), "");
        assert_eq!(declared_caps().len(), 0);
    }

    #[test]
    fn truncate_never_splits_code_points() {
        // "你好世界" = 12 bytes; budget 7 keeps two chars (6 bytes).
        assert_eq!(truncate_title_utf8("你好世界", 7).unwrap(), "你好");
        assert_eq!(truncate_title_utf8("a🐾b", 3).unwrap(), "a");
        assert_eq!(truncate_title_utf8("a🐾b", 5).unwrap(), "a🐾");
        assert_eq!(normalize_session_title("hello world", 6).unwrap(), "hello");
        assert!(truncate_title_utf8("x", 0).is_err());
        assert!(normalize_session_title("x", 0).is_err());
    }

    #[test]
    fn fallback_takes_leading_words_within_both_caps() {
        assert_eq!(
            fallback_session_title("  one   two three four ", 2, 100).unwrap(),
            "one two"
        );
        assert_eq!(fallback_session_title("one two three", 10, 7).unwrap(), "one two");
        assert_eq!(fallback_session_title("", 3, 10).unwrap(), "");
        assert!(fallback_session_title("x", 0, 10).is_err());
    }

    #[test]
    fn config_validation_mirrors_upstream() {
        let ok = SessionTitleConfig {
            fallback_max_words: 6,
            fallback_max_bytes: 48,
            max_title_bytes: 96,
        };
        assert_eq!(ok.validate().unwrap(), ok);
        let bad = SessionTitleConfig { fallback_max_bytes: 97, ..ok };
        assert_eq!(
            bad.validate().unwrap_err().code,
            SessionTitleErrorCode::InvalidConfig
        );
        let zero = SessionTitleConfig { fallback_max_words: 0, ..ok };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn fold_is_last_wins_and_debug_redacts_title() {
        let ev = |seq: u64, title: &str| TitleLogEvent {
            seq,
            time: seq * 10,
            data: SessionTitleEventData {
                title: title.to_string(),
                message_seqs: vec![1],
                source: SessionTitleSource::Fallback,
            },
        };
        assert_eq!(fold_session_title(&[]), None);
        let snap = fold_session_title(&[ev(1, "first secret"), ev(2, "second secret")]).unwrap();
        assert_eq!(snap.data.title, "second secret");
        assert_eq!(snap.event_seq, 2);
        assert_eq!(snap.updated_at, 20);
        assert!(!format!("{snap:?}").contains("secret"));
        let standing = apply_title_event(Some(snap.clone()), None).unwrap();
        assert_eq!(standing, snap);
    }

    #[test]
    fn title_input_state_keeps_first_and_counts() {
        let mut state = TitleInputState::default();
        state.apply(SessionTitleUserMessage { seq: 5, text: "first".into() });
        state.apply(SessionTitleUserMessage { seq: 9, text: "second".into() });
        assert_eq!(state.first.as_ref().unwrap().seq, 5);
        assert_eq!(state.count, 2);
        assert_eq!(state.last_seq, Some(9));
        // Huge input is scan-capped, never panics.
        let huge = "x".repeat(MAX_TITLE_INPUT_BYTES * 2);
        assert!(normalize_session_title(&huge, 16).unwrap().len() <= 16);
    }
}
