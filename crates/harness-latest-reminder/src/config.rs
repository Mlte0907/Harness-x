//! Fail-closed configuration validation, `<system-reminder>` framing, and pure step-admission
//! reminder selection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/latest-reminder/src/index.ts:30-94`
//!     (`name`, `Config`, `reportedTimeZone`, `reminderMessage`, `apply` config validation and
//!     latest user-message selection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero direct `Intl`/Env/Clock/Cordis I/O; caller
//!     injects `HostDefaults`, timestamp, and `TimeZoneOffsetResolver`)
//!   - `upstream/blood-guide/traps.txt:19-28` (DoS caps on step messages and reminder line length,
//!     fail-closed frame-escape check)
//!   - `AGENTS.md` §6 (structured errors; manual `Debug` redacts raw locale, timezone, and prose)

use std::fmt;

use crate::error::{LatestReminderError, LatestReminderErrorCode};
use crate::reminder::{
    reminder_language, render_reminder_with_resolver, BuiltinTimeZoneResolver, ReminderLanguage,
    TimeZoneOffsetResolver,
};

/// Plugin identifier matching DSH (`index.ts:30`).
pub const PLUGIN_NAME: &str = "latest-reminder";

/// Context source form matching DSH (`index.ts:57`).
pub const REMINDER_SOURCE_FORM: &str = "snapshot";

/// Opening frame tag (`index.ts:56`).
pub const SYSTEM_REMINDER_OPEN: &str = "<system-reminder>";

/// Closing frame tag (`index.ts:56`).
pub const SYSTEM_REMINDER_CLOSE: &str = "</system-reminder>";

/// Maximum byte length of a single formatted reminder line (DoS cap).
pub const MAX_REMINDER_LINE_BYTES: usize = 512;

/// Maximum messages scanned in a single step admission check (DoS cap).
pub const MAX_STEP_MESSAGES: usize = 4_096;

/// Caller-injected host defaults replacing direct `Intl.DateTimeFormat().resolvedOptions()` I/O
/// (`index.ts:68`).
///
/// Manual `Debug` redacts locale and timezone strings (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct HostDefaults {
    /// Host process BCP 47 locale tag (e.g. `"en-US"`, `"zh-Hans-CN"`).
    pub locale: String,
    /// Host process IANA time zone (e.g. `"UTC"`, `"Asia/Shanghai"`).
    pub time_zone: String,
}

impl HostDefaults {
    /// Construct host defaults from explicit locale and time zone strings.
    pub fn new(locale: impl Into<String>, time_zone: impl Into<String>) -> Self {
        Self {
            locale: locale.into(),
            time_zone: time_zone.into(),
        }
    }
}

impl Default for HostDefaults {
    fn default() -> Self {
        Self {
            locale: "en-US".to_owned(),
            time_zone: "UTC".to_owned(),
        }
    }
}

impl fmt::Debug for HostDefaults {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostDefaults")
            .field("locale_bytes", &self.locale.len())
            .field("time_zone_bytes", &self.time_zone.len())
            .finish()
    }
}

/// User-facing reminder plugin configuration (`index.ts:35-41`).
///
/// Manual `Debug` redacts `time_zone` (prints presence and byte length only).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct LatestReminderConfig {
    /// Language of the weekday and language segments (`None` uses host locale).
    pub language: Option<ReminderLanguage>,
    /// Fallback IANA zone when a user message reports no client time zone (`None` uses host zone).
    pub time_zone: Option<String>,
}

impl fmt::Debug for LatestReminderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LatestReminderConfig")
            .field("language", &self.language)
            .field("time_zone_bytes", &self.time_zone.as_ref().map(String::len))
            .finish()
    }
}

/// Validated, normalized runtime configuration (`index.ts:69-80`).
///
/// Manual `Debug` redacts `fallback_time_zone`.
#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedReminderConfig {
    /// Resolved reminder language.
    pub language: ReminderLanguage,
    /// Validated fallback IANA time zone.
    pub fallback_time_zone: String,
}

impl fmt::Debug for ResolvedReminderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedReminderConfig")
            .field("language", &self.language)
            .field("fallback_time_zone_bytes", &self.fallback_time_zone.len())
            .finish()
    }
}

impl LatestReminderConfig {
    /// Parse a raw optional language string and optional time zone, then validate fail-closed
    /// against [`BuiltinTimeZoneResolver`] (`index.ts:43-47,68-80`).
    pub fn from_raw(
        language: Option<&str>,
        time_zone: Option<String>,
    ) -> Result<Self, LatestReminderError> {
        let location =
            "harness-latest-reminder::config::LatestReminderConfig::from_raw (upstream: index.ts:43-47)";
        let parsed_language = match language {
            None => None,
            Some(raw) => match ReminderLanguage::parse(raw) {
                Some(lang) => Some(lang),
                None => {
                    return Err(LatestReminderError::new(
                        LatestReminderErrorCode::LatestReminderInvalidConfig,
                        "latest-reminder: unsupported language",
                        "one of zh, en, ja, es, fr, de, ru, pt",
                        format!("unsupported language ({} bytes)", raw.len()),
                        location,
                        "set language to one of REMINDER_LANGUAGES or omit to use host locale",
                    ));
                }
            },
        };
        Ok(Self {
            language: parsed_language,
            time_zone,
        })
    }

    /// Validate and resolve against [`BuiltinTimeZoneResolver`] (`index.ts:68-80`).
    pub fn resolve(
        &self,
        host: &HostDefaults,
    ) -> Result<ResolvedReminderConfig, LatestReminderError> {
        self.resolve_with_resolver(host, &BuiltinTimeZoneResolver)
    }

    /// Validate and resolve against a caller-supplied [`TimeZoneOffsetResolver`].
    pub fn resolve_with_resolver(
        &self,
        host: &HostDefaults,
        resolver: &dyn TimeZoneOffsetResolver,
    ) -> Result<ResolvedReminderConfig, LatestReminderError> {
        let language = self
            .language
            .unwrap_or_else(|| reminder_language(&host.locale));
        let fallback_time_zone = self
            .time_zone
            .as_deref()
            .unwrap_or(&host.time_zone)
            .to_owned();
        // Fail closed at load time by dry-rendering epoch 0 (index.ts:71-80).
        let _ = render_reminder_with_resolver(0, &fallback_time_zone, language, resolver)?;
        Ok(ResolvedReminderConfig {
            language,
            fallback_time_zone,
        })
    }
}

/// One structured snapshot section recorded on the durable reminder source (`index.ts:57`).
///
/// Manual `Debug` redacts `text` (prints byte length only).
#[derive(Clone, PartialEq, Eq)]
pub struct ReminderSection {
    /// Section producer name (`"latest-reminder"`).
    pub name: &'static str,
    /// Unframed reminder line text.
    pub text: String,
}

impl fmt::Debug for ReminderSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReminderSection")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// Durable attribution source matching DSH (`index.ts:57`).
#[derive(Clone, PartialEq, Eq)]
pub struct ReminderSource {
    /// Producer kind (`"latest-reminder"`).
    pub kind: &'static str,
    /// Context form (`"snapshot"`).
    pub form: &'static str,
    /// Snapshot sections.
    pub sections: Vec<ReminderSection>,
}

impl fmt::Debug for ReminderSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReminderSource")
            .field("kind", &self.kind)
            .field("form", &self.form)
            .field("sections_count", &self.sections.len())
            .finish()
    }
}

/// Complete `<system-reminder>` framed text and its durable source attribution (`index.ts:53-59`).
///
/// Manual `Debug` redacts rendered text.
#[derive(Clone, PartialEq, Eq)]
pub struct FramedReminder {
    /// Framed `<system-reminder>\n<line>\n</system-reminder>` text.
    pub text: String,
    /// Durable attribution metadata.
    pub source: ReminderSource,
}

impl fmt::Debug for FramedReminder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FramedReminder")
            .field("text_bytes", &self.text.len())
            .field("source", &self.source)
            .finish()
    }
}

/// Wrap one validated reminder line into a `<system-reminder>` frame and source attribution
/// (`index.ts:53-59`).
///
/// Rejects empty, overlong, multi-line, NUL-containing, or closing-tag-injecting lines fail-closed.
pub fn format_reminder_message(line: &str) -> Result<FramedReminder, LatestReminderError> {
    let location =
        "harness-latest-reminder::config::format_reminder_message (upstream: index.ts:53-59)";
    if line.is_empty()
        || line.len() > MAX_REMINDER_LINE_BYTES
        || line.contains('\n')
        || line.contains('\r')
        || line.contains('\0')
        || line.contains(SYSTEM_REMINDER_CLOSE)
    {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidInput,
            "reminder line violated single-line frame invariants",
            format!(
                "non-empty single line (<= {MAX_REMINDER_LINE_BYTES} bytes) without newlines, NUL, or </system-reminder>"
            ),
            format!("{} bytes", line.len()),
            location,
            "pass a line produced by render_reminder or render_reminder_for_date",
        ));
    }
    let text = format!("{SYSTEM_REMINDER_OPEN}\n{line}\n{SYSTEM_REMINDER_CLOSE}");
    Ok(FramedReminder {
        text,
        source: ReminderSource {
            kind: PLUGIN_NAME,
            form: REMINDER_SOURCE_FORM,
            sections: vec![ReminderSection {
                name: PLUGIN_NAME,
                text: line.to_owned(),
            }],
        },
    })
}

/// Minimal caller-projected metadata of one entering step message (`index.ts:49-51,85-88`).
///
/// Manual `Debug` redacts `client_time_zone`.
#[derive(Clone, PartialEq, Eq)]
pub struct StepMessageMeta {
    /// Whether this message came from a person (`source.kind === 'user'`).
    pub is_user: bool,
    /// Optional browser-reported IANA time zone (`source.clientTimeZone`).
    pub client_time_zone: Option<String>,
}

impl StepMessageMeta {
    /// Construct a user message metadata record.
    pub fn user(client_time_zone: Option<impl Into<String>>) -> Self {
        Self {
            is_user: true,
            client_time_zone: client_time_zone.map(Into::into),
        }
    }

    /// Construct a non-user message metadata record (e.g. tool result or plugin context).
    pub fn non_user() -> Self {
        Self {
            is_user: false,
            client_time_zone: None,
        }
    }
}

impl fmt::Debug for StepMessageMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepMessageMeta")
            .field("is_user", &self.is_user)
            .field(
                "client_time_zone_bytes",
                &self.client_time_zone.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Pure step-admission helper mirroring `index.ts:85-88`: selects the last entering user message,
/// resolves its `client_time_zone` or the configured fallback zone, and returns a framed reminder
/// (or `Ok(None)` when no entering message came from a person).
pub fn select_reminder_for_step(
    config: &ResolvedReminderConfig,
    messages: &[StepMessageMeta],
    now_ms: i64,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<Option<FramedReminder>, LatestReminderError> {
    let location =
        "harness-latest-reminder::config::select_reminder_for_step (upstream: index.ts:82-89)";
    if messages.len() > MAX_STEP_MESSAGES {
        return Err(LatestReminderError::new(
            LatestReminderErrorCode::LatestReminderInvalidInput,
            "step message list exceeds MAX_STEP_MESSAGES",
            format!("0..={MAX_STEP_MESSAGES} messages"),
            format!("{} messages", messages.len()),
            location,
            "bound entering step messages to MAX_STEP_MESSAGES",
        ));
    }
    let Some(last_user) = messages.iter().rev().find(|m| m.is_user) else {
        return Ok(None);
    };
    let tz = last_user
        .client_time_zone
        .as_deref()
        .unwrap_or(&config.fallback_time_zone);
    let line = render_reminder_with_resolver(now_ms, tz, config.language, resolver)?;
    let framed = format_reminder_message(&line)?;
    Ok(Some(framed))
}
