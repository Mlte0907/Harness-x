//! Browser request-zone canonicalization, derivation, and policy line rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/time-context/src/request-zone.ts:1-95`
//!     (`BrowserTimeZoneContext`, `reportedBrowserTimeZone`, `browserTimeZone`,
//!     `deriveBrowserTimeZoneContext`, `renderBrowserTimeZoneContext`)
//!   - `upstream/dsh/packages/util/time/src/instant.ts:36,75-97,265-280`
//!     (`IANA_TIME_ZONE`, `TimeZoneRejection`, `canonicalizeTimeZone`)
//!   - `upstream/dsh/packages/context/time-context/tests/request-zone.spec.ts:1-111`
//!     (missing/resolved/mixed derivation, canonical UTC/Area/Location enforcement, refusal classes,
//!     exact policy rendering)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `TimeZoneRejection`,
//!     `BrowserTimeZoneContext`)
//!   - `upstream/blood-guide/effects.txt:5-23` (reuses `harness-latest-reminder`'s
//!     `TimeZoneOffsetResolver` without duplicating offset tables or performing OS I/O)
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded segment depth, message count, and zone count
//!     caps; zero panics)
//!   - `AGENTS.md` §6 (manual `Debug` redacts raw time zone identifiers)

use std::collections::BTreeSet;
use std::fmt;

use harness_latest_reminder::{TimeZoneOffsetResolver, MAX_TIME_ZONE_BYTES};

use crate::error::{TimeContextError, TimeContextErrorCode};

/// Maximum slash-separated segments accepted in an IANA `Area/Location` zone name (depth cap).
pub const MAX_TIME_ZONE_SEGMENTS: usize = 8;

/// Maximum distinct or total browser zones processed in one request (DoS cap).
pub const MAX_BROWSER_ZONES: usize = 256;

/// Maximum entering step messages scanned when deriving browser zone context (DoS cap).
pub const MAX_STEP_MESSAGES: usize = 4_096;

/// Closed refusal classification matching `TimeZoneRejection` (`instant.ts:75-80`) plus
/// non-canonical alias rejection (`request-zone.ts:31-33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeZoneRejection {
    /// Empty string.
    Blank,
    /// Leading or trailing whitespace.
    Padded,
    /// Neither `"UTC"` nor a valid IANA `Area/Location` identifier (e.g. `"+08:00"`).
    NotAreaLocation,
    /// Well-formed `Area/Location` identifier not known to the active timezone resolver.
    Unsupported,
    /// Resolver returned a canonical name that did not match `UTC` or `Area/Location`.
    NotCanonicalShape,
    /// Input was a valid IANA alias whose canonical name differs (e.g. `"Etc/UTC"` -> `"UTC"`).
    NotCanonical,
}

/// Pure alias-to-canonical mapping for IANA aliases supported by
/// [`harness_latest_reminder::BuiltinTimeZoneResolver`].
///
/// Full historical IANA link tables are deferred to the host-wiring tzdb batch (A2).
pub fn canonical_iana_alias(value: &str) -> &str {
    match value {
        "Etc/UTC" | "Etc/UCT" | "Etc/Universal" | "Etc/GMT0" | "GMT" | "Z" => "UTC",
        "Asia/Chongqing" | "Asia/Harbin" | "Asia/Urumqi" | "PRC" => "Asia/Shanghai",
        "Japan" => "Asia/Tokyo",
        "Asia/Saigon" => "Asia/Ho_Chi_Minh",
        "Asia/Calcutta" => "Asia/Kolkata",
        "US/Eastern" => "America/New_York",
        "US/Central" => "America/Chicago",
        "US/Mountain" => "America/Denver",
        "US/Pacific" => "America/Los_Angeles",
        "Europe/Kiev" => "Europe/Kyiv",
        "Australia/Canberra" => "Australia/Sydney",
        other => other,
    }
}

/// Check whether `value` matches `^[A-Za-z][A-Za-z0-9_+.-]*(?:/[A-Za-z0-9_+.-]+)+$`
/// (`instant.ts:36`), bounded by [`MAX_TIME_ZONE_BYTES`] and [`MAX_TIME_ZONE_SEGMENTS`].
pub fn is_iana_area_location(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_TIME_ZONE_BYTES {
        return false;
    }
    let mut segments = 0usize;
    for (idx, seg) in value.split('/').enumerate() {
        segments = idx.saturating_add(1);
        if segments > MAX_TIME_ZONE_SEGMENTS || seg.is_empty() {
            return false;
        }
        let bytes = seg.as_bytes();
        if idx == 0 && !bytes[0].is_ascii_alphabetic() {
            return false;
        }
        if !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
        {
            return false;
        }
    }
    segments >= 2
}

/// Validate and canonicalize one raw IANA zone selector (`instant.ts:265-280`), delegating support
/// lookup to [`TimeZoneOffsetResolver`] from `harness-latest-reminder`.
pub fn canonicalize_time_zone(
    value: &str,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<String, TimeZoneRejection> {
    if value.is_empty() {
        return Err(TimeZoneRejection::Blank);
    }
    if value.len() > MAX_TIME_ZONE_BYTES {
        return Err(TimeZoneRejection::NotAreaLocation);
    }
    if value.trim() != value {
        return Err(TimeZoneRejection::Padded);
    }
    if value != "UTC" && !is_iana_area_location(value) {
        return Err(TimeZoneRejection::NotAreaLocation);
    }
    if resolver.offset_seconds(value, 0).is_none() {
        return Err(TimeZoneRejection::Unsupported);
    }
    let canonical = canonical_iana_alias(value);
    if canonical != "UTC" && !is_iana_area_location(canonical) {
        return Err(TimeZoneRejection::NotCanonicalShape);
    }
    Ok(canonical.to_owned())
}

/// Strictly validate a browser-reported zone at request preparation (`request-zone.ts:28-49`).
pub fn validate_browser_time_zone(
    value: &str,
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<String, TimeContextError> {
    let location = "harness-time-context::request_zone::validate_browser_time_zone (upstream: request-zone.ts:28-49)";
    match canonicalize_time_zone(value, resolver) {
        Ok(canonical) => {
            if canonical != value {
                return Err(TimeContextError::new(
                    TimeContextErrorCode::TimeContextInvalidBrowserZone,
                    "browser time zone must be canonical",
                    "canonical IANA time zone matching its normalized spelling",
                    format!("non-canonical zone alias ({} bytes)", value.len()),
                    location,
                    "canonicalize the clientTimeZone to its IANA canonical name before request preparation",
                ));
            }
            Ok(canonical)
        }
        Err(TimeZoneRejection::Unsupported) => Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidBrowserZone,
            "browser time zone is unsupported",
            "supported canonical UTC or IANA Area/Location",
            format!("unsupported zone ({} bytes)", value.len()),
            location,
            "supply a supported canonical IANA time zone or a host TimeZoneOffsetResolver",
        )),
        Err(
            TimeZoneRejection::Blank
            | TimeZoneRejection::Padded
            | TimeZoneRejection::NotAreaLocation,
        ) => Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidBrowserZone,
            "browser time zone must be canonical UTC or IANA Area/Location",
            "\"UTC\" or trimmed IANA Area/Location",
            format!("malformed zone ({} bytes)", value.len()),
            location,
            "supply \"UTC\" or an IANA Area/Location identifier without offsets or padding",
        )),
        Err(TimeZoneRejection::NotCanonicalShape | TimeZoneRejection::NotCanonical) => {
            Err(TimeContextError::new(
                TimeContextErrorCode::TimeContextInvalidBrowserZone,
                "browser time zone must be canonical",
                "canonical UTC or IANA Area/Location",
                format!("non-canonical zone ({} bytes)", value.len()),
                location,
                "supply a canonical IANA time zone name",
            ))
        }
    }
}

/// Minimal caller-projected metadata for one user/non-user message (`request-zone.ts:19-26`).
///
/// Manual `Debug` redacts `client_time_zone`.
#[derive(Clone, PartialEq, Eq)]
pub struct StepMessageSource {
    /// Whether `message.source.kind === 'user'`.
    pub is_user: bool,
    /// Optional `clientTimeZone` string reported by a user source.
    pub client_time_zone: Option<String>,
}

impl StepMessageSource {
    /// Construct a user message source with an optional `clientTimeZone`.
    pub fn user(client_time_zone: Option<impl Into<String>>) -> Self {
        Self {
            is_user: true,
            client_time_zone: client_time_zone.map(Into::into),
        }
    }

    /// Construct a non-user message source (e.g. plugin, retry, tool result).
    pub fn non_user(client_time_zone: Option<impl Into<String>>) -> Self {
        Self {
            is_user: false,
            client_time_zone: client_time_zone.map(Into::into),
        }
    }
}

impl fmt::Debug for StepMessageSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StepMessageSource")
            .field("is_user", &self.is_user)
            .field(
                "client_time_zone_bytes",
                &self.client_time_zone.as_ref().map(String::len),
            )
            .finish()
    }
}

/// Read the raw zone reported by a user source (`request-zone.ts:19-26`).
///
/// Only user sources with a string `client_time_zone` contribute; non-user sources (even if they
/// carry a `client_time_zone` field) return `None`.
pub fn reported_browser_time_zone(source: &StepMessageSource) -> Option<&str> {
    if source.is_user {
        source.client_time_zone.as_deref()
    } else {
        None
    }
}

/// Browser-zone facts for the messages selected while preparing a request (`request-zone.ts:8-11`).
///
/// Manual `Debug` redacts raw zone strings.
#[derive(Clone, PartialEq, Eq)]
pub enum BrowserTimeZoneContext {
    /// Exactly one unique canonical browser zone was reported.
    Resolved { time_zone: String },
    /// Two or more distinct canonical browser zones were reported (sorted, deduplicated).
    Mixed { time_zones: Vec<String> },
    /// No browser zone was reported by any user message in the turn.
    Missing,
}

impl fmt::Debug for BrowserTimeZoneContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolved { time_zone } => f
                .debug_struct("Resolved")
                .field("time_zone_bytes", &time_zone.len())
                .finish(),
            Self::Mixed { time_zones } => f
                .debug_struct("Mixed")
                .field("count", &time_zones.len())
                .finish(),
            Self::Missing => f.write_str("Missing"),
        }
    }
}

/// Derive the unique, mixed, or missing browser zone for the selected request messages
/// (`request-zone.ts:59-72`).
///
/// Validates every committed (`entered_time_zones`) and proposed (`messages`) zone fail-closed
/// before classifying, deduplicating, and sorting lexicographically.
pub fn derive_browser_time_zone_context(
    messages: &[StepMessageSource],
    entered_time_zones: &[String],
    resolver: &dyn TimeZoneOffsetResolver,
) -> Result<BrowserTimeZoneContext, TimeContextError> {
    let location = "harness-time-context::request_zone::derive_browser_time_zone_context (upstream: request-zone.ts:59-72)";
    if messages.len() > MAX_STEP_MESSAGES {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "step message count exceeds MAX_STEP_MESSAGES",
            format!("0..={MAX_STEP_MESSAGES} messages"),
            format!("{} messages", messages.len()),
            location,
            "bound proposed step messages to MAX_STEP_MESSAGES",
        ));
    }
    if entered_time_zones.len() > MAX_BROWSER_ZONES {
        return Err(TimeContextError::new(
            TimeContextErrorCode::TimeContextInvalidInput,
            "entered browser time zone count exceeds MAX_BROWSER_ZONES",
            format!("0..={MAX_BROWSER_ZONES} zones"),
            format!("{} zones", entered_time_zones.len()),
            location,
            "bound committed turn browser zones to MAX_BROWSER_ZONES",
        ));
    }

    let mut unique = BTreeSet::new();
    for raw in entered_time_zones {
        let valid = validate_browser_time_zone(raw, resolver)?;
        unique.insert(valid);
        if unique.len() > MAX_BROWSER_ZONES {
            return Err(TimeContextError::new(
                TimeContextErrorCode::TimeContextInvalidInput,
                "distinct browser time zones exceed MAX_BROWSER_ZONES",
                format!("<= {MAX_BROWSER_ZONES} distinct zones"),
                format!("{} zones", unique.len()),
                location,
                "bound distinct browser time zones per turn",
            ));
        }
    }
    for message in messages {
        if let Some(raw) = reported_browser_time_zone(message) {
            let valid = validate_browser_time_zone(raw, resolver)?;
            unique.insert(valid);
            if unique.len() > MAX_BROWSER_ZONES {
                return Err(TimeContextError::new(
                    TimeContextErrorCode::TimeContextInvalidInput,
                    "distinct browser time zones exceed MAX_BROWSER_ZONES",
                    format!("<= {MAX_BROWSER_ZONES} distinct zones"),
                    format!("{} zones", unique.len()),
                    location,
                    "bound distinct browser time zones per turn",
                ));
            }
        }
    }

    let sorted: Vec<String> = unique.into_iter().collect();
    match sorted.len() {
        0 => Ok(BrowserTimeZoneContext::Missing),
        1 => Ok(BrowserTimeZoneContext::Resolved {
            time_zone: sorted.into_iter().next().unwrap_or_default(),
        }),
        _ => Ok(BrowserTimeZoneContext::Mixed { time_zones: sorted }),
    }
}

/// JSON-escape one string matching ECMAScript `JSON.stringify`.
pub(crate) fn json_quote_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len().saturating_add(2));
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Render the model instruction line for one browser-zone context (`request-zone.ts:79-94`).
pub fn render_browser_time_zone_context(context: &BrowserTimeZoneContext) -> String {
    match context {
        BrowserTimeZoneContext::Resolved { time_zone } => format!(
            "Browser time zone for this request: {time_zone}. Interpret otherwise-unqualified dates and times in this zone."
        ),
        BrowserTimeZoneContext::Mixed { time_zones } => {
            let mut list = String::from("[");
            for (idx, tz) in time_zones.iter().enumerate() {
                if idx > 0 {
                    list.push(',');
                }
                list.push_str(&json_quote_str(tz));
            }
            list.push(']');
            format!(
                "Browser time zone for this request: mixed {list}. Ask the user to clarify otherwise-unqualified dates and times."
            )
        }
        BrowserTimeZoneContext::Missing => "Browser time zone for this request: unavailable. Ask the user to clarify otherwise-unqualified dates and times.".to_owned(),
    }
}
