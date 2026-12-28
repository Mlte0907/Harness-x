//! `harness-account` — Pure-`std` DeepSeek account, auth, and chat-import pure logic:
//! account/auth/chat-import vocabularies and branded identifiers, pure-`std` bounded
//! origin/browser/login/download URL validation, reserved deployment header checks,
//! platform response envelope & `initialization`/`exchange` shape validation (token
//! shape-checked only, never stored or echoed), profile & wallet decimal projections,
//! notification projections & ISO datetime validation, chat-history business-code
//! mapping, client identity headers & cookie merging, exponential logout retry delay
//! calculation, auth candidate ordering & destination binding, and chat-export v3
//! format/timestamp validation.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/account/deepseek-account/src/types.ts:6-195`
//!     (`AccountClientMetadata`, `SignInAttemptId`, `SignInErrorCode` 5 variants,
//!     `SignInAttemptPhase` 8 variants, `AccountViewStatus` 2 variants,
//!     `AccountUpdateType` 2 variants, `AccountUserId`, `AccountProfile`,
//!     `AccountCurrency` CNY/USD, `AccountWallet`, `AccountNotificationId`,
//!     `AccountNotificationEvent` 3 variants, `AccountNotificationAction`,
//!     `AccountNotification`, `AccountNotificationBatch`,
//!     `ChatHistoryExportRequestOutcome`, `ChatHistoryExport`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/protocol.ts:6-85,224-324`
//!     (`ACCOUNT_TOKEN_HEADER`, `PlatformAuthError`, `AccountUnauthorizedError`,
//!     `platformOrigin`, `browserUrl`, `platformHeaders`, `envelope`,
//!     `initialization`, `exchange`, `platformAnswer`, `loginOrigin`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/details.ts:6-36`
//!     (`user`, `decimal`, `wallet`, `summary`, `profile`, `projectProfile`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/notifications.ts:6-98`
//!     (`action`, `notification`, `list`, `readNotifications` skip logic,
//!     `readNotificationContent` id check, `sendNotificationEvent` `acked` check)
//!   - `upstream/dsh/packages/account/deepseek-account/src/chat-history.ts:6-78`
//!     (`EXPORT_OUTCOMES`, `DOWNLOAD_OUTCOMES`, `UNFINISHED`, `task`, `fetchable`,
//!     `requestExport`, `readExport`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/client-identity.ts:1-21`
//!     (`desktopClientHeaders`, `clientIdentityHeaders`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/client-metadata.ts:1-47`
//!     (`mergePlatformCookies`, `platformClientHeaders`, `platformWireLocale`)
//!   - `upstream/dsh/packages/account/deepseek-account/src/logout.ts:6-38`
//!     (`LogoutRetryPolicy`, `revokeAccount` retry delay `delayMs * 2^(attempt-1)`)
//!   - `upstream/dsh/packages/account/deepseek-auth/src/types.ts:9-117`
//!     (`DeepSeekAuthKind`, `DeepSeekAuthBilling`, `DeepSeekApiKeyHeader`,
//!     `DeepSeekAuthConnection`, `DeepSeekAuthDestination`, `DeepSeekAuthUnresolved`)
//!   - `upstream/dsh/packages/account/deepseek-auth/src/index.ts:24-200`
//!     (`OFFICIAL_BASE_URL`, `DEEPSEEK_API_KEY`, `DEEPSEEK_BASE_URL_ENV`,
//!     `DeepSeekAuthErrorCode` 3 variants, `unusableKey`, `order`, `candidates`,
//!     `candidate`, `unconnected`)
//!   - `upstream/dsh/packages/account/deepseek-chat-import/src/format.ts:11-147`
//!     (`SUPPORTED_EXPORT_FORMAT_VERSION`, `exportManifest`, `exportSessionIndex`,
//!     `exportSessionFile`, `knownFragment` 12 types, `parseKnownFragment`,
//!     `parseExportTime`)
//!   - `upstream/dsh/packages/account/deepseek-chat-import/src/types.ts:13-109`
//!     (`DeepseekChatImportFailureReason` 15 variants in upstream source)
//!   - `upstream/dsh/packages/account/deepseek-chat-import/src/protocol.ts:4-16`
//!     (`UPLOAD_PATH`, `UPLOAD_ROUTE`, `ACCOUNT_PATH`, `ACCOUNT_ROUTE`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero direct
//!     FS/Net/Process/Env/Clock IO; JSON values, HTTP statuses/bodies, and env values
//!     are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums with `as_str`/`FromStr`
//!     roundtrip for all vocabularies)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count/depth caps, checked
//!     arithmetic, zero panics on public APIs, structured errors convertible to
//!     five-field [`HarnessError`] per `AGENTS.md` §6)
//!   - Security & redaction: tokens are shape-validated only and NEVER stored in output
//!     structs or echoed in `Debug`/errors; URLs, contacts, names, headers, cookies,
//!     and branded IDs are redacted to lengths/counts in `Debug`.
//! - **Known differences** (`docs/tasks/M2-batch31.yaml`):
//!   - Account index service, credential storage, HTTP fetches, Cordis `deepseek-auth`
//!     service, and `deepseek-chat-import` archive/importer/upload live wiring are
//!     deferred to the host wiring batch.
//!   - `validate_exchange` checks the token shape (`^[\x21-\x7e]+$`) and records only
//!     `token_len: usize` without retaining the token string.
//!   - Branded IDs (`SignInAttemptId`, `AccountUserId`, `AccountNotificationId`)
//!     enforce non-empty bounded strings at runtime (DSH `Branded<T>` is compile-time-only).
//!   - Pure-`std` URL validation covers HTTP(S) and general scheme URLs fail-closed
//!     within [`MAX_URL_BYTES`] without an external `url` crate, rejecting raw control
//!     characters, backslashes in authority, and any `@` credential segment.
//!   - Upstream `deepseek-chat-import/src/types.ts:13-37` defines 15 variants of
//!     [`DeepseekChatImportFailureReason`] (task card summary noted 14); all 15
//!     upstream variants are faithfully implemented.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::str::FromStr;

use harness_caps::Cap;
use harness_types::{parse_json_with_limits, ErrorCode, HarnessError, JsonLimits, JsonValue};

// ---------------------------------------------------------------------------
// Constants & Bar v2 limits
// ---------------------------------------------------------------------------

/// Request header carrying the account token (`deepseek-account/src/protocol.ts:6`).
pub const ACCOUNT_TOKEN_HEADER: &str = "x-dsh-auth-token";

/// Maximum body size accepted by `platformAnswer` (`protocol.ts:252`).
pub const PLATFORM_ANSWER_MAX_BODY_BYTES: usize = 65_536;

/// Platform response code signifying an expired/rejected account token (`protocol.ts:261`).
pub const ACCOUNT_UNAUTHORIZED_CODE: i64 = 40_003;

/// Maximum positive poll delay in seconds accepted by notifications (`notifications.ts:20`).
pub const MAX_NOTIFICATION_POLL_SECONDS: f64 = 2_147_483_647.0 / 1_000.0;

/// IEEE-754 `Number.MAX_SAFE_INTEGER` (`2^53 - 1`).
pub const MAX_SAFE_INTEGER_I64: i64 = (1i64 << 53) - 1;

/// Base URL of the official DeepSeek API (`deepseek-auth/src/index.ts:25`).
pub const OFFICIAL_BASE_URL: &str = "https://api.deepseek.com";

/// Default credential reference of the official DeepSeek API key (`deepseek-auth/src/index.ts:28`).
pub const DEEPSEEK_API_KEY_REF: &str = "DEEPSEEK_API_KEY";

/// Launch-environment variable naming the default DeepSeek deployment (`deepseek-auth/src/index.ts:34`).
pub const DEEPSEEK_BASE_URL_ENV: &str = "DEEPSEEK_BASE_URL";

/// Supported DeepSeek chat export `manifest.json` version (`deepseek-chat-import/src/format.ts:11`).
pub const SUPPORTED_EXPORT_FORMAT_VERSION: i64 = 3;

/// Absolute route below `/api` receiving one export archive (`deepseek-chat-import/src/protocol.ts:4`).
pub const UPLOAD_PATH: &str = "/api/deepseek-chat-import/archive";

/// Browser-relative form of [`UPLOAD_PATH`] (`deepseek-chat-import/src/protocol.ts:10`).
pub const UPLOAD_ROUTE: &str = "api/deepseek-chat-import/archive";

/// Absolute route below `/api` importing signed-in account chat history (`deepseek-chat-import/src/protocol.ts:13`).
pub const ACCOUNT_PATH: &str = "/api/deepseek-chat-import/account";

/// Browser-relative form of [`ACCOUNT_PATH`] (`deepseek-chat-import/src/protocol.ts:16`).
pub const ACCOUNT_ROUTE: &str = "api/deepseek-chat-import/account";

/// Reserved deployment headers forbidden in `platformHeaders` (`protocol.ts:70`).
pub const RESERVED_PLATFORM_HEADERS: [&str; 7] = [
    "authorization",
    ACCOUNT_TOKEN_HEADER,
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "content-type",
];

// Bar v2 DoS caps
/// Bar v2 cap on UTF-8 bytes accepted in branded account/attempt/notification IDs.
pub const MAX_BRANDED_ID_BYTES: usize = 1_024;
/// Bar v2 cap on UTF-8 bytes accepted in URL inputs.
pub const MAX_URL_BYTES: usize = 8_192;
/// Bar v2 cap on UTF-8 bytes accepted in a token during shape validation.
pub const MAX_TOKEN_BYTES: usize = 4_096;
/// Bar v2 cap on headers in `platform_headers`.
pub const MAX_PLATFORM_HEADERS: usize = 64;
/// Bar v2 cap on UTF-8 bytes in a single HTTP header name.
pub const MAX_HEADER_NAME_BYTES: usize = 256;
/// Bar v2 cap on UTF-8 bytes in a single HTTP header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 8_192;
/// Bar v2 cap on UTF-8 bytes in a decimal balance string.
pub const MAX_DECIMAL_BYTES: usize = 128;
/// Bar v2 cap on wallets in a single wallet summary list.
pub const MAX_WALLETS: usize = 64;
/// Bar v2 cap on notifications in a single notification batch.
pub const MAX_NOTIFICATIONS: usize = 512;
/// Bar v2 cap on actions on a single notification.
pub const MAX_NOTIFICATION_ACTIONS: usize = 32;
/// Bar v2 cap on UTF-8 bytes in cookie headers passed to [`merge_platform_cookies`].
pub const MAX_COOKIE_HEADER_BYTES: usize = 16_384;
/// Bar v2 cap on distinct cookies retained by [`merge_platform_cookies`].
pub const MAX_COOKIES: usize = 256;
/// Bar v2 cap on logout retry count (prevents shift overflow in `2^(attempt-1)`).
pub const MAX_LOGOUT_RETRIES: u32 = 32;
/// Bar v2 cap on entries in chat-import session index or session messages.
pub const MAX_EXPORT_ITEMS: usize = 65_536;
/// Bar v2 cap on fragments per exported message or files/results per fragment.
pub const MAX_EXPORT_FRAGMENTS: usize = 4_096;
/// Bar v2 cap on UTF-8 bytes in a timestamp string.
pub const MAX_TIMESTAMP_BYTES: usize = 64;

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

fn invalid_input(
    expected: impl Into<String>,
    found: impl Into<String>,
    location: &'static str,
    fix_hint: &'static str,
) -> HarnessError {
    HarnessError::new(ErrorCode::InvalidInput, expected, found, location, fix_hint)
}

// ---------------------------------------------------------------------------
// Account Vocabularies (`deepseek-account/src/types.ts`)
// ---------------------------------------------------------------------------

/// Safe sign-in / protocol failure codes (`deepseek-account/src/types.ts:22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignInErrorCode {
    /// `'no-response'`
    NoResponse,
    /// `'network'`
    Network,
    /// `'protocol'`
    Protocol,
    /// `'expired'`
    Expired,
    /// `'storage'`
    Storage,
}

impl SignInErrorCode {
    /// All 5 sign-in error codes in upstream order (`types.ts:22`).
    pub const ALL: [Self; 5] = [
        Self::NoResponse,
        Self::Network,
        Self::Protocol,
        Self::Expired,
        Self::Storage,
    ];

    /// Stable wire string (`types.ts:22`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoResponse => "no-response",
            Self::Network => "network",
            Self::Protocol => "protocol",
            Self::Expired => "expired",
            Self::Storage => "storage",
        }
    }

    /// Parse one wire sign-in error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "no-response" => Some(Self::NoResponse),
            "network" => Some(Self::Network),
            "protocol" => Some(Self::Protocol),
            "expired" => Some(Self::Expired),
            "storage" => Some(Self::Storage),
            _ => None,
        }
    }
}

impl fmt::Display for SignInErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SignInErrorCode {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "one of no-response, network, protocol, expired, storage",
                format!("raw_len={}", s.len()),
                "harness-account::SignInErrorCode::from_str (types.ts:22)",
                "use a valid SignInErrorCode value",
            )
        })
    }
}

/// Lifecycle phase of a local sign-in attempt (`types.ts:26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignInAttemptPhase {
    /// `'initializing'`
    Initializing,
    /// `'waiting-browser'`
    WaitingBrowser,
    /// `'exchanging'`
    Exchanging,
    /// `'committing'`
    Committing,
    /// `'succeeded'`
    Succeeded,
    /// `'cancelled'`
    Cancelled,
    /// `'expired'`
    Expired,
    /// `'failed'`
    Failed,
}

impl SignInAttemptPhase {
    /// All 8 phases in upstream order (`types.ts:26`).
    pub const ALL: [Self; 8] = [
        Self::Initializing,
        Self::WaitingBrowser,
        Self::Exchanging,
        Self::Committing,
        Self::Succeeded,
        Self::Cancelled,
        Self::Expired,
        Self::Failed,
    ];

    /// Stable wire string (`types.ts:26`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Initializing => "initializing",
            Self::WaitingBrowser => "waiting-browser",
            Self::Exchanging => "exchanging",
            Self::Committing => "committing",
            Self::Succeeded => "succeeded",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Failed => "failed",
        }
    }

    /// Parse one wire phase string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "initializing" => Some(Self::Initializing),
            "waiting-browser" => Some(Self::WaitingBrowser),
            "exchanging" => Some(Self::Exchanging),
            "committing" => Some(Self::Committing),
            "succeeded" => Some(Self::Succeeded),
            "cancelled" => Some(Self::Cancelled),
            "expired" => Some(Self::Expired),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

impl fmt::Display for SignInAttemptPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SignInAttemptPhase {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "one of the 8 SignInAttemptPhase values",
                format!("raw_len={}", s.len()),
                "harness-account::SignInAttemptPhase::from_str (types.ts:26)",
                "use a valid SignInAttemptPhase value",
            )
        })
    }
}

/// Stored-account presence status (`types.ts:38`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountViewStatus {
    /// `'signed-out'`
    SignedOut,
    /// `'credential-stored'`
    CredentialStored,
}

impl AccountViewStatus {
    /// Both statuses in upstream order (`types.ts:38`).
    pub const ALL: [Self; 2] = [Self::SignedOut, Self::CredentialStored];

    /// Stable wire string (`types.ts:38`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignedOut => "signed-out",
            Self::CredentialStored => "credential-stored",
        }
    }

    /// Parse one wire status string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "signed-out" => Some(Self::SignedOut),
            "credential-stored" => Some(Self::CredentialStored),
            _ => None,
        }
    }
}

impl fmt::Display for AccountViewStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountViewStatus {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "signed-out or credential-stored",
                format!("raw_len={}", s.len()),
                "harness-account::AccountViewStatus::from_str (types.ts:38)",
                "use signed-out or credential-stored",
            )
        })
    }
}

/// Ordered account update stream item kind (`types.ts:46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountUpdateType {
    /// `'snapshot'`
    Snapshot,
    /// `'credentials-changed'`
    CredentialsChanged,
}

impl AccountUpdateType {
    /// Both update types in upstream order (`types.ts:46`).
    pub const ALL: [Self; 2] = [Self::Snapshot, Self::CredentialsChanged];

    /// Stable wire string (`types.ts:46`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "snapshot",
            Self::CredentialsChanged => "credentials-changed",
        }
    }

    /// Parse one wire update type string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "snapshot" => Some(Self::Snapshot),
            "credentials-changed" => Some(Self::CredentialsChanged),
            _ => None,
        }
    }
}

impl fmt::Display for AccountUpdateType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountUpdateType {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "snapshot or credentials-changed",
                format!("raw_len={}", s.len()),
                "harness-account::AccountUpdateType::from_str (types.ts:46)",
                "use snapshot or credentials-changed",
            )
        })
    }
}

/// Supported Platform wallet currencies (`types.ts:62`, `details.ts:15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountCurrency {
    /// `'CNY'`
    Cny,
    /// `'USD'`
    Usd,
}

impl AccountCurrency {
    /// Both currencies in upstream order (`types.ts:62`).
    pub const ALL: [Self; 2] = [Self::Cny, Self::Usd];

    /// Stable wire string (`types.ts:62`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cny => "CNY",
            Self::Usd => "USD",
        }
    }

    /// Parse one wire currency string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "CNY" => Some(Self::Cny),
            "USD" => Some(Self::Usd),
            _ => None,
        }
    }
}

impl fmt::Display for AccountCurrency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountCurrency {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "CNY or USD",
                format!("raw_len={}", s.len()),
                "harness-account::AccountCurrency::from_str (types.ts:62)",
                "use CNY or USD",
            )
        })
    }
}

/// Account notification interaction event (`types.ts:73`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountNotificationEvent {
    /// `'displayed'`
    Displayed,
    /// `'cta_clicked'`
    CtaClicked,
    /// `'dismissed'`
    Dismissed,
}

impl AccountNotificationEvent {
    /// All 3 notification events in upstream order (`types.ts:73`).
    pub const ALL: [Self; 3] = [Self::Displayed, Self::CtaClicked, Self::Dismissed];

    /// Stable wire string (`types.ts:73`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Displayed => "displayed",
            Self::CtaClicked => "cta_clicked",
            Self::Dismissed => "dismissed",
        }
    }

    /// Parse one wire event string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "displayed" => Some(Self::Displayed),
            "cta_clicked" => Some(Self::CtaClicked),
            "dismissed" => Some(Self::Dismissed),
            _ => None,
        }
    }
}

impl fmt::Display for AccountNotificationEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountNotificationEvent {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "displayed, cta_clicked, or dismissed",
                format!("raw_len={}", s.len()),
                "harness-account::AccountNotificationEvent::from_str (types.ts:73)",
                "use displayed, cta_clicked, or dismissed",
            )
        })
    }
}

/// Visual button style of an account notification action (`types.ts:77`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountNotificationActionStyle {
    /// `'primary'`
    Primary,
    /// `'secondary'`
    Secondary,
}

impl AccountNotificationActionStyle {
    /// Both styles in upstream order (`types.ts:77`).
    pub const ALL: [Self; 2] = [Self::Primary, Self::Secondary];

    /// Stable wire string (`types.ts:77`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
        }
    }

    /// Parse one wire style string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "primary" => Some(Self::Primary),
            "secondary" => Some(Self::Secondary),
            _ => None,
        }
    }
}

impl fmt::Display for AccountNotificationActionStyle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AccountNotificationActionStyle {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "primary or secondary",
                format!("raw_len={}", s.len()),
                "harness-account::AccountNotificationActionStyle::from_str (types.ts:77)",
                "use primary or secondary",
            )
        })
    }
}

/// Action target supported by account notifications (`types.ts:78`, `notifications.ts:9-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccountNotificationTarget {
    /// `{ type: 'app_route', name: 'account' }`
    AppRouteAccount,
    /// `{ type: 'dismiss' }`
    Dismiss,
}

impl AccountNotificationTarget {
    /// Both targets in upstream order (`types.ts:78`).
    pub const ALL: [Self; 2] = [Self::AppRouteAccount, Self::Dismiss];

    /// Wire `type` discriminant.
    pub const fn wire_type(self) -> &'static str {
        match self {
            Self::AppRouteAccount => "app_route",
            Self::Dismiss => "dismiss",
        }
    }

    /// Wire `name` field when `type == "app_route"`.
    pub const fn wire_route_name(self) -> Option<&'static str> {
        match self {
            Self::AppRouteAccount => Some("account"),
            Self::Dismiss => None,
        }
    }
}

/// Outcome of a chat-history export request (`types.ts:141`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChatHistoryExportRequestOutcome {
    /// `'created'`
    Created,
    /// `'exists'`
    Exists,
    /// `'no-chat-user'`
    NoChatUser,
}

impl ChatHistoryExportRequestOutcome {
    /// All 3 outcomes in upstream order (`types.ts:141`).
    pub const ALL: [Self; 3] = [Self::Created, Self::Exists, Self::NoChatUser];

    /// Stable wire string (`types.ts:141`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Exists => "exists",
            Self::NoChatUser => "no-chat-user",
        }
    }

    /// Parse one wire outcome string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "created" => Some(Self::Created),
            "exists" => Some(Self::Exists),
            "no-chat-user" => Some(Self::NoChatUser),
            _ => None,
        }
    }
}

impl fmt::Display for ChatHistoryExportRequestOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ChatHistoryExportRequestOutcome {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "created, exists, or no-chat-user",
                format!("raw_len={}", s.len()),
                "harness-account::ChatHistoryExportRequestOutcome::from_str (types.ts:141)",
                "use created, exists, or no-chat-user",
            )
        })
    }
}

/// Discriminant status of a [`ChatHistoryExport`] (`types.ts:144-160`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChatHistoryExportStatus {
    /// `'no-chat-user'`
    NoChatUser,
    /// `'none'`
    None,
    /// `'expired'`
    Expired,
    /// `'queued'`
    Queued,
    /// `'running'`
    Running,
    /// `'failed'`
    Failed,
    /// `'finished'`
    Finished,
}

impl ChatHistoryExportStatus {
    /// All 7 statuses in upstream order (`types.ts:144-160`).
    pub const ALL: [Self; 7] = [
        Self::NoChatUser,
        Self::None,
        Self::Expired,
        Self::Queued,
        Self::Running,
        Self::Failed,
        Self::Finished,
    ];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoChatUser => "no-chat-user",
            Self::None => "none",
            Self::Expired => "expired",
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Failed => "failed",
            Self::Finished => "finished",
        }
    }

    /// Parse one wire status string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "no-chat-user" => Some(Self::NoChatUser),
            "none" => Some(Self::None),
            "expired" => Some(Self::Expired),
            "queued" => Some(Self::Queued),
            "running" => Some(Self::Running),
            "failed" => Some(Self::Failed),
            "finished" => Some(Self::Finished),
            _ => None,
        }
    }
}

impl fmt::Display for ChatHistoryExportStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ChatHistoryExportStatus {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "one of the 7 ChatHistoryExportStatus values",
                format!("raw_len={}", s.len()),
                "harness-account::ChatHistoryExportStatus::from_str (types.ts:144-160)",
                "use a valid ChatHistoryExportStatus value",
            )
        })
    }
}

/// The account's latest chat-history export task (`types.ts:144-160`).
///
/// `Debug` redacts `download_url` to byte length only.
#[derive(Clone, PartialEq, Eq)]
pub enum ChatHistoryExport {
    /// The account has never used DeepSeek chat.
    NoChatUser,
    /// No export was ever requested.
    None,
    /// The latest export's result is past its retention.
    Expired,
    /// Export waits for a worker (`INIT`).
    Queued,
    /// Export is being written (`PENDING`).
    Running,
    /// Export failed (`FAILED`).
    Failed,
    /// Export finished (`FINISHED`).
    Finished {
        /// Signed download URL (redacted in `Debug`).
        download_url: String,
        /// Completion timestamp in Unix epoch milliseconds.
        exported_at: i64,
    },
}

impl ChatHistoryExport {
    /// Status discriminant for this export record.
    pub const fn status(&self) -> ChatHistoryExportStatus {
        match self {
            Self::NoChatUser => ChatHistoryExportStatus::NoChatUser,
            Self::None => ChatHistoryExportStatus::None,
            Self::Expired => ChatHistoryExportStatus::Expired,
            Self::Queued => ChatHistoryExportStatus::Queued,
            Self::Running => ChatHistoryExportStatus::Running,
            Self::Failed => ChatHistoryExportStatus::Failed,
            Self::Finished { .. } => ChatHistoryExportStatus::Finished,
        }
    }
}

impl fmt::Debug for ChatHistoryExport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoChatUser => f.write_str("ChatHistoryExport::NoChatUser"),
            Self::None => f.write_str("ChatHistoryExport::None"),
            Self::Expired => f.write_str("ChatHistoryExport::Expired"),
            Self::Queued => f.write_str("ChatHistoryExport::Queued"),
            Self::Running => f.write_str("ChatHistoryExport::Running"),
            Self::Failed => f.write_str("ChatHistoryExport::Failed"),
            Self::Finished {
                download_url,
                exported_at,
            } => f
                .debug_struct("Finished")
                .field("download_url_len", &download_url.len())
                .field("exported_at", exported_at)
                .finish(),
        }
    }
}

// ---------------------------------------------------------------------------
// Branded Identifiers (`types.ts:15,51,71`) — redacted Debug
// ---------------------------------------------------------------------------

macro_rules! define_redacted_brand {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        location = $loc:literal;
    ) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// Construct a non-empty bounded branded identifier.
            pub fn new(raw: impl Into<String>) -> Result<Self, HarnessError> {
                let value = raw.into();
                if value.is_empty() {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidId,
                        concat!("non-empty ", stringify!($name)),
                        "len=0",
                        $loc,
                        concat!("provide a non-empty string for ", stringify!($name)),
                    ));
                }
                if value.len() > MAX_BRANDED_ID_BYTES {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidId,
                        format!("{} <= {MAX_BRANDED_ID_BYTES} bytes", stringify!($name)),
                        format!("len={}", value.len()),
                        $loc,
                        "bound identifier byte length within MAX_BRANDED_ID_BYTES",
                    ));
                }
                Ok(Self(value))
            }

            /// Borrow the underlying identifier string.
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Byte length of the identifier.
            pub fn len(&self) -> usize {
                self.0.len()
            }

            /// Always `false` for a constructed identifier.
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }

            /// Consume the brand and return the owned `String`.
            pub fn into_inner(self) -> String {
                self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(<{} bytes>)", stringify!($name), self.0.len())
            }
        }

        impl FromStr for $name {
            type Err = HarnessError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }
    };
}

define_redacted_brand! {
    /// Identity of one local login attempt (`deepseek-account/src/types.ts:15`).
    pub struct SignInAttemptId;
    location = "harness-account::SignInAttemptId::new (types.ts:15)";
}

define_redacted_brand! {
    /// Platform account identifier supplied by the current-user endpoint (`types.ts:51`).
    pub struct AccountUserId;
    location = "harness-account::AccountUserId::new (types.ts:51)";
}

define_redacted_brand! {
    /// Opaque string notification identity (`types.ts:71`).
    pub struct AccountNotificationId;
    location = "harness-account::AccountNotificationId::new (types.ts:71)";
}

// ---------------------------------------------------------------------------
// PlatformAuthError & Pure-std Bounded URL Parser (`protocol.ts`)
// ---------------------------------------------------------------------------

/// Protocol error exposing a stable [`SignInErrorCode`], never a response body or URL
/// (`protocol.ts:9-18`).
#[derive(Clone, PartialEq, Eq)]
pub struct PlatformAuthError {
    /// Safe error classification.
    pub code: SignInErrorCode,
    /// Whether this error represents an HTTP 401 / code 40003 token rejection
    /// (`AccountUnauthorizedError`, `protocol.ts:15-17`).
    pub unauthorized: bool,
    /// Module/function provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
}

impl PlatformAuthError {
    /// Construct a [`PlatformAuthError`].
    pub const fn new(
        code: SignInErrorCode,
        location: &'static str,
        fix_hint: &'static str,
    ) -> Self {
        Self {
            code,
            unauthorized: false,
            location,
            fix_hint,
        }
    }

    /// Construct an [`AccountUnauthorizedError`] equivalent (`code = Expired`, `unauthorized = true`).
    pub const fn unauthorized(location: &'static str, fix_hint: &'static str) -> Self {
        Self {
            code: SignInErrorCode::Expired,
            unauthorized: true,
            location,
            fix_hint,
        }
    }

    /// Convert to workspace five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        let code = match self.code {
            SignInErrorCode::Protocol => ErrorCode::InvalidInput,
            SignInErrorCode::Expired => ErrorCode::InvalidState,
            SignInErrorCode::NoResponse | SignInErrorCode::Network | SignInErrorCode::Storage => {
                ErrorCode::IoError
            }
        };
        HarnessError::new(
            code,
            "valid account protocol exchange",
            format!(
                "sign_in_error={}, unauthorized={}",
                self.code.as_str(),
                self.unauthorized
            ),
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for PlatformAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformAuthError")
            .field("code", &self.code)
            .field("unauthorized", &self.unauthorized)
            .field("location", &self.location)
            .finish()
    }
}

impl fmt::Display for PlatformAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "account: {} at {} (hint: {})",
            self.code, self.location, self.fix_hint
        )
    }
}

impl std::error::Error for PlatformAuthError {}

impl From<PlatformAuthError> for HarnessError {
    fn from(value: PlatformAuthError) -> Self {
        value.into_harness_error()
    }
}

/// Pure-`std` bounded parsed HTTP(S) URL. Never derives `Debug` with raw URL fields.
struct ParsedHttpUrl {
    scheme: String,      // lowercase "http" or "https"
    hostname: String,    // lowercase host, bracketed if IPv6 like "[::1]"
    port: Option<u16>,   // explicit port if provided
    has_credentials: bool,
    pathname: String,    // starts with '/'
    search: String,      // "" or "?..."
    hash: String,        // "" or "#..."
}

impl ParsedHttpUrl {
    fn is_loopback(&self) -> bool {
        matches!(self.hostname.as_str(), "localhost" | "127.0.0.1" | "[::1]")
    }

    fn normalized_origin(&self) -> String {
        let default_port = match self.scheme.as_str() {
            "http" => Some(80),
            "https" => Some(443),
            _ => None,
        };
        match self.port {
            Some(p) if Some(p) != default_port => format!("{}://{}:{}", self.scheme, self.hostname, p),
            _ => format!("{}://{}", self.scheme, self.hostname),
        }
    }

    fn normalized_href(&self) -> String {
        format!(
            "{}{}{}{}",
            self.normalized_origin(),
            self.pathname,
            self.search,
            self.hash
        )
    }
}

fn is_valid_ipv6_literal(inner: &str) -> bool {
    if inner.is_empty() || inner.len() > 45 {
        return false;
    }
    if !inner
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
    {
        return false;
    }
    inner.contains(':')
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        return is_valid_ipv6_literal(&host[1..host.len() - 1]);
    }
    if host.contains('[') || host.contains(']') || host.starts_with('.') || host.contains("..") {
        return false;
    }
    host.bytes().all(|b| {
        b.is_ascii_alphanumeric() || b == b'-' || b == b'.'
    })
}

fn parse_http_url_bounded(raw: &str) -> Option<ParsedHttpUrl> {
    if raw.is_empty() || raw.len() > MAX_URL_BYTES {
        return None;
    }
    // Reject ASCII control characters, whitespace, and backslashes in URL (fail-closed)
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return None;
    }
    let sep = raw.find("://")?;
    let scheme = raw[..sep].to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let after_scheme = &raw[sep + 3..];

    // Split fragment `#`
    let (before_hash, hash) = match after_scheme.find('#') {
        Some(idx) => (&after_scheme[..idx], after_scheme[idx..].to_owned()),
        None => (after_scheme, String::new()),
    };

    // Split query `?`
    let (before_query, search) = match before_hash.find('?') {
        Some(idx) => (&before_hash[..idx], before_hash[idx..].to_owned()),
        None => (before_hash, String::new()),
    };

    // Split authority and path at first `/`
    let (authority, pathname) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], before_query[idx..].to_owned()),
        None => (before_query, "/".to_owned()),
    };

    if authority.is_empty() {
        return None;
    }

    // Check credentials `@`
    let (has_credentials, hostport) = match authority.rfind('@') {
        Some(idx) => (true, &authority[idx + 1..]),
        None => (false, authority),
    };

    if hostport.is_empty() {
        return None;
    }

    // Parse host and optional port
    let (host_raw, port_raw) = if hostport.starts_with('[') {
        let close = hostport.find(']')?;
        let host_slice = &hostport[..=close];
        let rest = &hostport[close + 1..];
        if rest.is_empty() {
            (host_slice, None)
        } else if let Some(p) = rest.strip_prefix(':') {
            (host_slice, Some(p))
        } else {
            return None;
        }
    } else if let Some(colon) = hostport.rfind(':') {
        (&hostport[..colon], Some(&hostport[colon + 1..]))
    } else {
        (hostport, None)
    };

    let hostname = host_raw.to_ascii_lowercase();
    if !is_valid_hostname(&hostname) {
        return None;
    }

    let port = match port_raw {
        None | Some("") => None,
        Some(digits) => {
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(digits.parse::<u16>().ok()?)
        }
    };

    Some(ParsedHttpUrl {
        scheme,
        hostname,
        port,
        has_credentials,
        pathname,
        search,
        hash,
    })
}

/// Configuration field named in [`platform_origin`] validation errors (`protocol.ts:27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformOriginField {
    /// `'platformOrigin'`
    PlatformOrigin,
    /// `'harnessOrigin'`
    HarnessOrigin,
}

impl PlatformOriginField {
    /// Both configuration fields.
    pub const ALL: [Self; 2] = [Self::PlatformOrigin, Self::HarnessOrigin];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlatformOrigin => "platformOrigin",
            Self::HarnessOrigin => "harnessOrigin",
        }
    }

    /// Parse one field name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "platformOrigin" => Some(Self::PlatformOrigin),
            "harnessOrigin" => Some(Self::HarnessOrigin),
            _ => None,
        }
    }
}

impl fmt::Display for PlatformOriginField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlatformOriginField {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "platformOrigin or harnessOrigin",
                format!("raw_len={}", s.len()),
                "harness-account::PlatformOriginField::from_str (protocol.ts:27)",
                "use platformOrigin or harnessOrigin",
            )
        })
    }
}

/// Accept HTTPS platform endpoints, or explicitly configured loopback HTTP (`protocol.ts:26-34`).
///
/// Never echoes the raw URL in error diagnostics.
pub fn platform_origin(
    value: &str,
    allow_loopback_http: bool,
    field: PlatformOriginField,
) -> Result<String, HarnessError> {
    let location = "harness-account::platform_origin (protocol.ts:26-34)";
    let reject = || {
        HarnessError::new(
            ErrorCode::InvalidInput,
            format!(
                "account: {} must be an HTTPS origin or explicitly enabled loopback HTTP origin",
                field.as_str()
            ),
            format!("url_len={}", value.len()),
            location,
            "provide an HTTPS origin (or loopback HTTP when enabled) with no credentials, path, query, or fragment",
        )
    };
    let Some(url) = parse_http_url_bounded(value) else {
        return Err(reject());
    };
    let scheme_ok =
        url.scheme == "https" || (allow_loopback_http && url.is_loopback() && url.scheme == "http");
    if url.has_credentials
        || url.pathname != "/"
        || !url.search.is_empty()
        || !url.hash.is_empty()
        || !scheme_ok
    {
        return Err(reject());
    }
    Ok(url.normalized_origin())
}

/// Accept a browser-accessible loopback HTTP origin with an explicit non-zero port
/// (`protocol.ts:314-324`).
pub fn login_origin(value: &str) -> Result<String, PlatformAuthError> {
    let location = "harness-account::login_origin (protocol.ts:314-324)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "supply http://localhost:<port>, http://127.0.0.1:<port>, or http://[::1]:<port> with non-zero port and no path/query/hash",
        )
    };
    let Some(url) = parse_http_url_bounded(value) else {
        return Err(reject());
    };
    // Verify explicit numeric port syntax matching /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\]):([0-9]+)\/?$/i
    let trimmed = value.strip_suffix('/').unwrap_or(value);
    let lower_prefix = trimmed.get(..7).map(str::to_ascii_lowercase);
    if lower_prefix.as_deref() != Some("http://") {
        return Err(reject());
    }
    let after_scheme = &trimmed[7..];
    let explicit_port_str = after_scheme
        .strip_prefix("localhost:")
        .or_else(|| {
            if after_scheme.len() >= 10 && after_scheme[..10].eq_ignore_ascii_case("localhost:") {
                Some(&after_scheme[10..])
            } else {
                None
            }
        })
        .or_else(|| after_scheme.strip_prefix("127.0.0.1:"))
        .or_else(|| after_scheme.strip_prefix("[::1]:"));

    let Some(port_digits) = explicit_port_str else {
        return Err(reject());
    };
    if port_digits.is_empty() || !port_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(reject());
    }
    let Ok(port_num) = port_digits.parse::<u16>() else {
        return Err(reject());
    };
    if port_num == 0
        || url.scheme != "http"
        || !url.is_loopback()
        || url.has_credentials
        || url.pathname != "/"
        || !url.search.is_empty()
        || !url.hash.is_empty()
    {
        return Err(reject());
    }
    Ok(format!("http://{}:{port_num}", url.hostname))
}

/// Validate platform-owned browser destinations without forwarding arbitrary URLs
/// (`protocol.ts:44-59`).
///
/// Never echoes the raw URL in error diagnostics.
pub fn browser_url(
    value: &str,
    origin: &str,
    path: &str,
    rewrite_origin: bool,
) -> Result<String, PlatformAuthError> {
    let location = "harness-account::browser_url (protocol.ts:44-59)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "supply a valid URL matching configured origin and exact path without credentials or fragment",
        )
    };
    let Some(url) = parse_http_url_bounded(value) else {
        return Err(reject());
    };
    let normalized_origin = url.normalized_origin();
    let allowed_origin = normalized_origin == origin || (rewrite_origin && url.scheme == "https");
    if !allowed_origin || url.pathname != path || url.has_credentials || !url.hash.is_empty() {
        return Err(reject());
    }
    if rewrite_origin {
        Ok(format!("{origin}{}{}", url.pathname, url.search))
    } else {
        Ok(url.normalized_href())
    }
}

fn is_valid_http_header_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return false;
    }
    name.bytes().all(|b| {
        matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~' | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
        )
    })
}

fn normalize_http_header_value(value: &str) -> Option<String> {
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return None;
    }
    // Fetch Headers.set trims leading/trailing HTTP tab/space and rejects NUL, CR, LF, or > U+00FF.
    let trimmed = value.trim_matches(|c| matches!(c, ' ' | '\t'));
    if trimmed
        .chars()
        .any(|c| c == '\0' || c == '\r' || c == '\n' || (c as u32) > 0xFF)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Validate Host-only deployment headers without exposing their values in diagnostics
/// (`protocol.ts:66-77`).
pub fn platform_headers(
    values: &[(String, String)],
) -> Result<BTreeMap<String, String>, HarnessError> {
    let location = "harness-account::platform_headers (protocol.ts:66-77)";
    if values.len() > MAX_PLATFORM_HEADERS {
        return Err(invalid_input(
            format!("<= {MAX_PLATFORM_HEADERS} deployment headers"),
            format!("headers_len={}", values.len()),
            location,
            "bound deployment header count within MAX_PLATFORM_HEADERS",
        ));
    }
    let mut out = BTreeMap::new();
    let mut seen = HashSet::with_capacity(values.len());
    for (name, value) in values {
        let key = name.to_ascii_lowercase();
        if RESERVED_PLATFORM_HEADERS.contains(&key.as_str()) || !seen.insert(key.clone()) {
            return Err(invalid_input(
                "non-reserved distinct deployment headers",
                "account: requestHeaders contains a reserved or duplicate header",
                location,
                "remove reserved (authorization, x-dsh-auth-token, host, content-length, transfer-encoding, connection, content-type) and duplicate headers",
            ));
        }
        if !is_valid_http_header_name(name) {
            return Err(invalid_input(
                "valid HTTP header name",
                "account: requestHeaders contains an invalid header",
                location,
                "use RFC 7230 token characters for header names",
            ));
        }
        let Some(normalized_value) = normalize_http_header_value(value) else {
            return Err(invalid_input(
                "valid HTTP header value",
                "account: requestHeaders contains an invalid header",
                location,
                "omit CR, LF, NUL, and non-Latin-1 characters from header values",
            ));
        };
        out.insert(key, normalized_value);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Envelope Decision & Initialization / Exchange Validation (`protocol.ts`)
// ---------------------------------------------------------------------------

/// A Platform answer whose business code its caller interprets (`protocol.ts:163-168`).
///
/// `Debug` redacts `biz_data` via [`JsonValue`].
#[derive(Debug, Clone, PartialEq)]
pub struct AccountBusinessAnswer {
    /// `biz_code` of the answer.
    pub biz_code: i64,
    /// `biz_data` payload of the answer, if present.
    pub biz_data: Option<JsonValue>,
}

fn json_as_safe_int(value: &JsonValue) -> Option<i64> {
    match value {
        JsonValue::Int(n) if (-MAX_SAFE_INTEGER_I64..=MAX_SAFE_INTEGER_I64).contains(n) => Some(*n),
        JsonValue::Float(f)
            if f.is_finite()
                && f.fract() == 0.0
                && f.abs() <= MAX_SAFE_INTEGER_I64 as f64 =>
        {
            Some(*f as i64)
        }
        _ => None,
    }
}

fn json_as_finite_f64(value: &JsonValue) -> Option<f64> {
    match value {
        JsonValue::Int(n) => Some(*n as f64),
        JsonValue::Float(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// Pure decision logic for `platformAnswer` (`protocol.ts:224-308`):
/// - HTTP 401 with token header -> unauthorized (`Expired`)
/// - Non-2xx -> `Network`
/// - Body > 65536 bytes or malformed JSON -> `Protocol`
/// - `code == 40003` with token header -> unauthorized (`Expired`)
/// - Requires `code == 0` + `data.biz_code` int
/// - Non-zero `biz_code` passes through when `business == true`, else `Protocol`.
pub fn decide_platform_answer(
    status: u16,
    has_token_header: bool,
    body: &[u8],
    business: bool,
) -> Result<AccountBusinessAnswer, PlatformAuthError> {
    let location = "harness-account::decide_platform_answer (protocol.ts:224-308)";
    if status == 401 && has_token_header {
        return Err(PlatformAuthError::unauthorized(
            location,
            "re-authenticate after HTTP 401 token rejection",
        ));
    }
    if !(200..300).contains(&status) {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Network,
            location,
            "retry on transient HTTP error or verify endpoint availability",
        ));
    }
    if body.len() > PLATFORM_ANSWER_MAX_BODY_BYTES {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer body must not exceed 65536 bytes",
        ));
    }
    let text = std::str::from_utf8(body).map_err(|_| {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer body must be valid UTF-8 JSON",
        )
    })?;
    let limits = JsonLimits::new(32, 16_384, PLATFORM_ANSWER_MAX_BODY_BYTES);
    let payload = parse_json_with_limits(text, limits).map_err(|_| {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer body must be bounded valid JSON",
        )
    })?;
    let Some(root) = payload.as_object() else {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer root must be a JSON object",
        ));
    };
    let top_code = root.get("code").and_then(json_as_safe_int);
    if top_code == Some(ACCOUNT_UNAUTHORIZED_CODE) && has_token_header {
        return Err(PlatformAuthError::unauthorized(
            location,
            "re-authenticate after code 40003 token rejection",
        ));
    }
    if top_code != Some(0) {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer envelope requires code == 0",
        ));
    }
    let Some(data) = root.get("data").and_then(JsonValue::as_object) else {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer envelope requires object data",
        ));
    };
    let Some(biz_code) = data.get("biz_code").and_then(json_as_safe_int) else {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "platform answer envelope requires integer data.biz_code",
        ));
    };
    if biz_code != 0 && !business {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "non-zero biz_code rejected in non-business mode",
        ));
    }
    let biz_data = data.get("biz_data").cloned();
    Ok(AccountBusinessAnswer { biz_code, biz_data })
}

/// Validated `initialization` response payload (`protocol.ts:81-83`).
///
/// `Debug` redacts `authorize_url` and `authorize_id` to byte lengths.
#[derive(Clone, PartialEq)]
pub struct InitializationPayload {
    /// Browser authorization URL (redacted in `Debug`).
    pub authorize_url: String,
    /// Non-empty authorization attempt identifier (redacted in `Debug`).
    pub authorize_id: String,
    /// Positive expiration duration in seconds.
    pub expires_in: f64,
}

impl fmt::Debug for InitializationPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InitializationPayload")
            .field("authorize_url_len", &self.authorize_url.len())
            .field("authorize_id_len", &self.authorize_id.len())
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

/// Validate `initialization` shape (`authorize_url`, non-empty `authorize_id`, positive `expires_in`)
/// (`protocol.ts:81-83`).
pub fn validate_initialization(value: &JsonValue) -> Result<InitializationPayload, PlatformAuthError> {
    let location = "harness-account::validate_initialization (protocol.ts:81-83)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "initialization requires valid authorize_url, non-empty authorize_id, and positive expires_in",
        )
    };
    let Some(obj) = value.as_object() else {
        return Err(reject());
    };
    let Some(authorize_url) = obj.get("authorize_url").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    if parse_http_url_bounded(authorize_url).is_none() {
        return Err(reject());
    }
    let Some(authorize_id) = obj.get("authorize_id").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    if authorize_id.is_empty() || authorize_id.len() > MAX_BRANDED_ID_BYTES {
        return Err(reject());
    }
    let Some(expires_in) = obj.get("expires_in").and_then(json_as_finite_f64) else {
        return Err(reject());
    };
    if !(expires_in > 0.0) {
        return Err(reject());
    }
    Ok(InitializationPayload {
        authorize_url: authorize_url.to_owned(),
        authorize_id: authorize_id.to_owned(),
        expires_in,
    })
}

/// Validate visible-ASCII exchange token shape (`^[\x21-\x7e]+$`) within [`MAX_TOKEN_BYTES`]
/// (`protocol.ts:85`).
///
/// Shape check only: never stores or logs the token.
pub fn is_valid_exchange_token_shape(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Validated `exchange` payload metadata (`protocol.ts:85`).
///
/// **Security invariant**: the token itself is NEVER stored here — only `token_len` is
/// recorded after shape verification. `Debug` redacts `authorized_url` and `user`.
#[derive(Clone, PartialEq)]
pub struct ExchangePayload {
    /// Verified byte length of the visible-ASCII token (token value is discarded).
    pub token_len: usize,
    /// Post-authorization completion URL (redacted in `Debug`).
    pub authorized_url: String,
    /// Optional raw user object (redacted in `Debug`).
    pub user: Option<JsonValue>,
}

impl fmt::Debug for ExchangePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExchangePayload")
            .field("token_len", &self.token_len)
            .field("authorized_url_len", &self.authorized_url.len())
            .field("has_user", &self.user.is_some())
            .finish()
    }
}

/// Validate `exchange` response shape (`token` visible ASCII shape-check only, `authorized_url` URL,
/// optional `user`) without storing the token (`protocol.ts:85`).
pub fn validate_exchange(value: &JsonValue) -> Result<ExchangePayload, PlatformAuthError> {
    let location = "harness-account::validate_exchange (protocol.ts:85)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "exchange requires visible-ASCII token and valid authorized_url",
        )
    };
    let Some(obj) = value.as_object() else {
        return Err(reject());
    };
    let Some(token) = obj.get("token").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    if !is_valid_exchange_token_shape(token) {
        return Err(reject());
    }
    let Some(authorized_url) = obj.get("authorized_url").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    if parse_http_url_bounded(authorized_url).is_none() {
        return Err(reject());
    }
    Ok(ExchangePayload {
        token_len: token.len(),
        authorized_url: authorized_url.to_owned(),
        user: obj.get("user").cloned(),
    })
}

// ---------------------------------------------------------------------------
// Details Projection: Profile & Wallet Decimal (`details.ts`)
// ---------------------------------------------------------------------------

/// Projected UI account profile (`types.ts:53-59`, `details.ts:22-36`).
///
/// `Debug` redacts `name`, `contact`, and `avatar_url` to lengths/presence.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountProfile {
    /// Optional stable account user id.
    pub id: Option<AccountUserId>,
    /// Optional display name (empty string normalized to `None`).
    pub name: Option<String>,
    /// Contact fallback chain: `mobile > mobile_number > email`, empty normalized to `None`.
    pub contact: Option<String>,
    /// Optional profile avatar URL (empty string normalized to `None`).
    pub avatar_url: Option<String>,
}

impl fmt::Debug for AccountProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountProfile")
            .field("id", &self.id)
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("contact_len", &self.contact.as_ref().map(String::len))
            .field("avatar_url_len", &self.avatar_url.as_ref().map(String::len))
            .finish()
    }
}

/// Platform recharge or bonus wallet balance (`types.ts:61-64`, `details.ts:14-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountWallet {
    /// Wallet currency (`CNY` or `USD`).
    pub currency: AccountCurrency,
    /// Validated decimal string retaining server precision.
    pub balance: String,
}

/// Projected wallet summary (`details.ts:17,57-60`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountWalletSummary {
    /// Normal recharge wallets.
    pub normal_wallets: Vec<AccountWallet>,
    /// Bonus wallets.
    pub bonus_wallets: Vec<AccountWallet>,
}

/// Validate Platform wallet decimal string matching `/^-?(?:\d+(?:\.\d*)?|\.\d+)(?:e[+-]?\d+)?$/i`
/// within [`MAX_DECIMAL_BYTES`] (`details.ts:13`).
pub fn is_valid_wallet_decimal(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_DECIMAL_BYTES {
        return false;
    }
    let bytes = value.as_bytes();
    let mut i = 0usize;
    if bytes[i] == b'-' {
        i += 1;
        if i >= bytes.len() {
            return false;
        }
    }
    let mantissa_start = i;
    let mut int_digits = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        int_digits += 1;
        i += 1;
    }
    let mut frac_digits = 0usize;
    if i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            frac_digits += 1;
            i += 1;
        }
        if int_digits == 0 && frac_digits == 0 {
            return false;
        }
    } else if int_digits == 0 || i == mantissa_start {
        return false;
    }
    if i < bytes.len() {
        if bytes[i] != b'e' && bytes[i] != b'E' {
            return false;
        }
        i += 1;
        if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
            i += 1;
        }
        let mut exp_digits = 0usize;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            exp_digits += 1;
            i += 1;
        }
        if exp_digits == 0 {
            return false;
        }
    }
    i == bytes.len()
}

fn non_empty_string(s: Option<&str>) -> Option<String> {
    s.filter(|v| !v.is_empty()).map(str::to_owned)
}

/// Project Platform user JSON into [`AccountProfile`] (`details.ts:6-10,22-36`).
pub fn project_profile(value: &JsonValue) -> Result<AccountProfile, PlatformAuthError> {
    let location = "harness-account::project_profile (details.ts:6-10,22-36)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "user payload requires string email and valid optional id/mobile/mobile_number/id_profile",
        )
    };
    let Some(obj) = value.as_object() else {
        return Err(reject());
    };
    let id = match obj.get("id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => {
            Some(AccountUserId::new(s.clone()).map_err(|_| reject())?)
        }
        Some(_) => return Err(reject()),
    };
    let Some(email) = obj.get("email").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    let mobile = match obj.get("mobile") {
        None => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => return Err(reject()),
    };
    let mobile_number = match obj.get("mobile_number") {
        None => None,
        Some(JsonValue::String(s)) => Some(s.as_str()),
        Some(_) => return Err(reject()),
    };
    let (name, avatar_url) = match obj.get("id_profile") {
        None | Some(JsonValue::Null) => (None, None),
        Some(JsonValue::Object(prof)) => {
            let name = match prof.get("name") {
                Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => non_empty_string(Some(s.as_str())),
                _ => return Err(reject()),
            };
            let picture = match prof.get("picture") {
                None | Some(JsonValue::Null) => None,
                Some(JsonValue::String(s)) => non_empty_string(Some(s.as_str())),
                Some(_) => return Err(reject()),
            };
            (name, picture)
        }
        Some(_) => return Err(reject()),
    };
    let contact = non_empty_string(mobile)
        .or_else(|| non_empty_string(mobile_number))
        .or_else(|| non_empty_string(Some(email)));
    Ok(AccountProfile {
        id,
        name,
        contact,
        avatar_url,
    })
}

fn parse_wallet_array(
    value: Option<&JsonValue>,
    location: &'static str,
) -> Result<Vec<AccountWallet>, PlatformAuthError> {
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "wallet list requires bounded array of {currency: CNY|USD, balance: decimal}",
        )
    };
    let Some(items) = value.and_then(JsonValue::as_array) else {
        return Err(reject());
    };
    if items.len() > MAX_WALLETS {
        return Err(reject());
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(reject());
        };
        let Some(cur_str) = obj.get("currency").and_then(JsonValue::as_str) else {
            return Err(reject());
        };
        let Some(currency) = AccountCurrency::parse(cur_str) else {
            return Err(reject());
        };
        let Some(balance) = obj.get("balance").and_then(JsonValue::as_str) else {
            return Err(reject());
        };
        if !is_valid_wallet_decimal(balance) {
            return Err(reject());
        }
        out.push(AccountWallet {
            currency,
            balance: balance.to_owned(),
        });
    }
    Ok(out)
}

/// Project Platform wallet summary JSON into [`AccountWalletSummary`] (`details.ts:14-17,57-60`).
pub fn project_wallet_summary(value: &JsonValue) -> Result<AccountWalletSummary, PlatformAuthError> {
    let location = "harness-account::project_wallet_summary (details.ts:14-17,57-60)";
    let Some(obj) = value.as_object() else {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "wallet summary must be a JSON object with normal_wallets and bonus_wallets",
        ));
    };
    let normal_wallets = parse_wallet_array(obj.get("normal_wallets"), location)?;
    let bonus_wallets = parse_wallet_array(obj.get("bonus_wallets"), location)?;
    Ok(AccountWalletSummary {
        normal_wallets,
        bonus_wallets,
    })
}

// ---------------------------------------------------------------------------
// Notifications Projection & ISO Datetime Validator (`notifications.ts`)
// ---------------------------------------------------------------------------

/// Client action on an account notification (`types.ts:75-79`).
#[derive(Clone, PartialEq, Eq)]
pub struct AccountNotificationAction {
    /// Localized button label (redacted in `Debug`).
    pub label: String,
    /// Visual style (`primary` or `secondary`).
    pub style: AccountNotificationActionStyle,
    /// Action target (`app_route: account` or `dismiss`).
    pub target: AccountNotificationTarget,
}

impl fmt::Debug for AccountNotificationAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountNotificationAction")
            .field("label_len", &self.label.len())
            .field("style", &self.style)
            .field("target", &self.target)
            .finish()
    }
}

/// One validated account notification (`types.ts:81-90`).
///
/// `Debug` redacts `title`, `body`, and `data`.
#[derive(Clone, PartialEq)]
pub struct AccountNotification {
    /// Stable notification id.
    pub id: AccountNotificationId,
    /// Creation ISO datetime with offset.
    pub created_at: String,
    /// Optional expiry ISO datetime with offset (`None` = never expires).
    pub display_until: Option<String>,
    /// Localized title (redacted in `Debug`).
    pub title: String,
    /// Localized body (redacted in `Debug`).
    pub body: String,
    /// Supported actions.
    pub actions: Vec<AccountNotificationAction>,
    /// Optional business payload (redacted in `Debug`).
    pub data: Option<JsonValue>,
}

impl fmt::Debug for AccountNotification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountNotification")
            .field("id", &self.id)
            .field("created_at", &self.created_at)
            .field("display_until", &self.display_until)
            .field("title_len", &self.title.len())
            .field("body_len", &self.body.len())
            .field("actions_len", &self.actions.len())
            .field("has_data", &self.data.is_some())
            .finish()
    }
}

/// Projected notification batch with skipped malformed entry count (`notifications.ts:53-68`).
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedNotificationBatch {
    /// Positive delay in seconds before polling again.
    pub next_poll_after_seconds: f64,
    /// Valid notifications in server order.
    pub notifications: Vec<AccountNotification>,
    /// Number of unsupported/malformed notification entries skipped.
    pub skipped_count: usize,
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

struct ParsedRfc3339 {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millis: u32,
    offset_seconds: i64,
}

fn parse_rfc3339_datetime(raw: &str) -> Option<ParsedRfc3339> {
    if raw.len() < 20 || raw.len() > MAX_TIMESTAMP_BYTES {
        return None;
    }
    let b = raw.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year = i64::from(parse_ascii_digits_u32(&b[0..4])?);
    let month = parse_ascii_digits_u32(&b[5..7])?;
    let day = parse_ascii_digits_u32(&b[8..10])?;
    let hour = parse_ascii_digits_u32(&b[11..13])?;
    let minute = parse_ascii_digits_u32(&b[14..16])?;
    let second = parse_ascii_digits_u32(&b[17..19])?;

    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    let mut pos = 19usize;
    let mut millis = 0u32;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        // Compute millisecond value by taking up to first 3 fractional digits and scaling
        let mut ms = 0u32;
        for idx in 0..3 {
            ms *= 10;
            if idx < frac_len {
                ms += u32::from(b[frac_start + idx] - b'0');
            }
        }
        millis = ms;
    }

    if pos >= b.len() {
        return None;
    }
    let offset_seconds = match b[pos] {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return None;
            }
            0i64
        }
        b'+' | b'-' => {
            let sign: i64 = if b[pos] == b'+' { 1 } else { -1 };
            if pos + 6 != b.len() || b[pos + 3] != b':' {
                return None;
            }
            let off_h = parse_ascii_digits_u32(&b[pos + 1..pos + 3])?;
            let off_m = parse_ascii_digits_u32(&b[pos + 4..pos + 6])?;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            sign * (i64::from(off_h) * 3600 + i64::from(off_m) * 60)
        }
        _ => return None,
    };

    Some(ParsedRfc3339 {
        year,
        month,
        day,
        hour,
        minute,
        second,
        millis,
        offset_seconds,
    })
}

/// Bounded ISO 8601 / RFC 3339 datetime-with-offset shape check
/// (`notifications.ts:15-16`, `z.iso.datetime({ offset: true })`).
pub fn is_valid_iso_datetime_with_offset(value: &str) -> bool {
    parse_rfc3339_datetime(value).is_some()
}

fn parse_notification_entry(value: &JsonValue) -> Option<AccountNotification> {
    let obj = value.as_object()?;
    let id = AccountNotificationId::new(obj.get("id")?.as_str()?).ok()?;
    let created_at = obj.get("created_at")?.as_str()?;
    if !is_valid_iso_datetime_with_offset(created_at) {
        return None;
    }
    let display_until = match obj.get("display_until")? {
        JsonValue::Null => None,
        JsonValue::String(s) if is_valid_iso_datetime_with_offset(s) => Some(s.clone()),
        _ => return None,
    };
    let title = obj.get("title")?.as_str()?.to_owned();
    let body = obj.get("body")?.as_str()?.to_owned();
    let actions_raw = obj.get("actions")?.as_array()?;
    if actions_raw.len() > MAX_NOTIFICATION_ACTIONS {
        return None;
    }
    let mut actions = Vec::with_capacity(actions_raw.len());
    for item in actions_raw {
        let a_obj = item.as_object()?;
        let label = a_obj.get("label")?.as_str()?.to_owned();
        let style = AccountNotificationActionStyle::parse(a_obj.get("style")?.as_str()?)?;
        let target_obj = a_obj.get("target")?.as_object()?;
        let target = match target_obj.get("type")?.as_str()? {
            "app_route" => {
                if target_obj.get("name")?.as_str()? != "account" {
                    return None;
                }
                AccountNotificationTarget::AppRouteAccount
            }
            "dismiss" => AccountNotificationTarget::Dismiss,
            _ => return None,
        };
        actions.push(AccountNotificationAction {
            label,
            style,
            target,
        });
    }
    let data = obj.get("data").cloned();
    Some(AccountNotification {
        id,
        created_at: created_at.to_owned(),
        display_until,
        title,
        body,
        actions,
        data,
    })
}

/// Project a notification list payload, skipping malformed entries while counting them
/// (`notifications.ts:19-22,53-68`).
pub fn project_notification_batch(
    value: &JsonValue,
) -> Result<ProjectedNotificationBatch, PlatformAuthError> {
    let location = "harness-account::project_notification_batch (notifications.ts:53-68)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "notification list requires positive next_poll_after <= 2147483.647 and bounded notifications array",
        )
    };
    let Some(obj) = value.as_object() else {
        return Err(reject());
    };
    let Some(next_poll) = obj.get("next_poll_after").and_then(json_as_finite_f64) else {
        return Err(reject());
    };
    if !(next_poll > 0.0 && next_poll <= MAX_NOTIFICATION_POLL_SECONDS) {
        return Err(reject());
    }
    let Some(entries) = obj.get("notifications").and_then(JsonValue::as_array) else {
        return Err(reject());
    };
    if entries.len() > MAX_NOTIFICATIONS {
        return Err(reject());
    }
    let mut notifications = Vec::new();
    let mut skipped_count = 0usize;
    for entry in entries {
        if let Some(projected) = parse_notification_entry(entry) {
            notifications.push(projected);
        } else {
            skipped_count = skipped_count.saturating_add(1);
        }
    }
    Ok(ProjectedNotificationBatch {
        next_poll_after_seconds: next_poll,
        notifications,
        skipped_count,
    })
}

/// Project single notification content, requiring its `id` to match `expected_id`
/// (`notifications.ts:79-84`).
pub fn project_notification_content(
    value: &JsonValue,
    expected_id: &AccountNotificationId,
) -> Result<AccountNotification, PlatformAuthError> {
    let location = "harness-account::project_notification_content (notifications.ts:79-84)";
    let Some(notification) = parse_notification_entry(value) else {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "notification content payload is malformed",
        ));
    };
    if &notification.id != expected_id {
        return Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "notification content id must match requested notification id",
        ));
    }
    Ok(notification)
}

/// Validate notification event acknowledgement (`{ acked: boolean }`)
/// (`notifications.ts:95-98`).
pub fn validate_notification_event_ack(value: &JsonValue) -> Result<bool, PlatformAuthError> {
    let location = "harness-account::validate_notification_event_ack (notifications.ts:95-98)";
    value
        .as_object()
        .and_then(|obj| obj.get("acked"))
        .and_then(JsonValue::as_bool)
        .ok_or_else(|| {
            PlatformAuthError::new(
                SignInErrorCode::Protocol,
                location,
                "notification event response requires boolean acked field",
            )
        })
}

// ---------------------------------------------------------------------------
// Chat-History Business Codes & Download Projection (`chat-history.ts`)
// ---------------------------------------------------------------------------

/// Map `GET /api/v0/chat_history/export` business code (`0/1/2`) (`chat-history.ts:7-9,52-56`).
pub fn map_export_request_outcome(
    biz_code: i64,
) -> Result<ChatHistoryExportRequestOutcome, PlatformAuthError> {
    match biz_code {
        0 => Ok(ChatHistoryExportRequestOutcome::Created),
        1 => Ok(ChatHistoryExportRequestOutcome::NoChatUser),
        2 => Ok(ChatHistoryExportRequestOutcome::Exists),
        _ => Err(PlatformAuthError::new(
            SignInErrorCode::Protocol,
            "harness-account::map_export_request_outcome (chat-history.ts:7-9,52-56)",
            "expected chat_history/export biz_code 0, 1, or 2",
        )),
    }
}

/// Accept a signed download link over HTTPS, or over loopback HTTP when `allow_loopback_http`
/// is enabled, with no embedded credentials (`chat-history.ts:36-41`).
pub fn is_fetchable_download_url(value: &str, allow_loopback_http: bool) -> bool {
    let Some(url) = parse_http_url_bounded(value) else {
        return false;
    };
    if url.has_credentials {
        return false;
    }
    url.scheme == "https" || (allow_loopback_http && url.is_loopback() && url.scheme == "http")
}

/// Project `GET /api/v0/chat_history/download` business code and payload (`chat-history.ts:11-23,67-78`).
pub fn project_chat_history_download(
    biz_code: i64,
    biz_data: Option<&JsonValue>,
    allow_loopback_http: bool,
) -> Result<ChatHistoryExport, PlatformAuthError> {
    let location = "harness-account::project_chat_history_download (chat-history.ts:11-23,67-78)";
    let reject = || {
        PlatformAuthError::new(
            SignInErrorCode::Protocol,
            location,
            "invalid chat_history/download business code, task shape, download URL, or exported_at timestamp",
        )
    };
    if biz_code != 0 {
        return match biz_code {
            1 => Ok(ChatHistoryExport::NoChatUser),
            2 => Ok(ChatHistoryExport::None),
            3 => Ok(ChatHistoryExport::Expired),
            _ => Err(reject()),
        };
    }
    let Some(obj) = biz_data.and_then(JsonValue::as_object) else {
        return Err(reject());
    };
    let Some(status) = obj.get("status").and_then(JsonValue::as_str) else {
        return Err(reject());
    };
    match status {
        "INIT" => Ok(ChatHistoryExport::Queued),
        "PENDING" => Ok(ChatHistoryExport::Running),
        "FAILED" => Ok(ChatHistoryExport::Failed),
        "FINISHED" => {
            let Some(url) = obj.get("history_download_url").and_then(JsonValue::as_str) else {
                return Err(reject());
            };
            if !is_fetchable_download_url(url, allow_loopback_http) {
                return Err(reject());
            }
            let Some(exported_secs) = obj.get("exported_at").and_then(json_as_safe_int) else {
                return Err(reject());
            };
            if exported_secs < 0 {
                return Err(reject());
            }
            let Some(exported_ms) = exported_secs.checked_mul(1_000) else {
                return Err(reject());
            };
            if exported_ms > MAX_SAFE_INTEGER_I64 {
                return Err(reject());
            }
            Ok(ChatHistoryExport::Finished {
                download_url: url.to_owned(),
                exported_at: exported_ms,
            })
        }
        _ => Err(reject()),
    }
}

// ---------------------------------------------------------------------------
// Client Headers, Wire Locale, Cookie Merge (`client-identity.ts`, `client-metadata.ts`)
// ---------------------------------------------------------------------------

/// Desktop operating system supplied by the Desktop composition (`client-identity.ts:8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DesktopPlatform {
    /// `'darwin'` -> `'desktop-mac'`
    Darwin,
    /// `'win32'` -> `'desktop-win'`
    Win32,
    /// `'linux'` -> `'desktop-linux'`
    Linux,
}

impl DesktopPlatform {
    /// All 3 desktop platforms in upstream order (`client-identity.ts:8`).
    pub const ALL: [Self; 3] = [Self::Darwin, Self::Win32, Self::Linux];

    /// Input OS string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Darwin => "darwin",
            Self::Win32 => "win32",
            Self::Linux => "linux",
        }
    }

    /// Wire `x-client-platform` header value (`client-identity.ts:10`).
    pub const fn wire_header_value(self) -> &'static str {
        match self {
            Self::Darwin => "desktop-mac",
            Self::Win32 => "desktop-win",
            Self::Linux => "desktop-linux",
        }
    }

    /// Parse one OS name.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "darwin" => Some(Self::Darwin),
            "win32" => Some(Self::Win32),
            "linux" => Some(Self::Linux),
            _ => None,
        }
    }
}

impl fmt::Display for DesktopPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DesktopPlatform {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "darwin, win32, or linux",
                format!("raw_len={}", s.len()),
                "harness-account::DesktopPlatform::from_str (client-identity.ts:8)",
                "use darwin, win32, or linux",
            )
        })
    }
}

/// Region-tagged Platform wire locale (`client-metadata.ts:44-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformWireLocale {
    /// `'zh_CN'`
    ZhCn,
    /// `'en_US'`
    EnUs,
}

impl PlatformWireLocale {
    /// Both wire locales.
    pub const ALL: [Self; 2] = [Self::ZhCn, Self::EnUs];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ZhCn => "zh_CN",
            Self::EnUs => "en_US",
        }
    }

    /// Parse one wire locale string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "zh_CN" => Some(Self::ZhCn),
            "en_US" => Some(Self::EnUs),
            _ => None,
        }
    }
}

impl fmt::Display for PlatformWireLocale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PlatformWireLocale {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "zh_CN or en_US",
                format!("raw_len={}", s.len()),
                "harness-account::PlatformWireLocale::from_str (client-metadata.ts:44)",
                "use zh_CN or en_US",
            )
        })
    }
}

/// Identity of the requesting UI for one account operation (`types.ts:7-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountClientMetadata {
    /// Caller version string.
    pub version: String,
    /// Active UI language; primary subtag selects wire locale.
    pub locale: String,
    /// Offset from UTC in seconds, positive east of Greenwich.
    pub timezone_offset_seconds: i64,
}

/// Identify a native Desktop client, or return an empty map outside Desktop
/// (`client-identity.ts:8-11`).
pub fn desktop_client_headers(platform: Option<DesktopPlatform>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(p) = platform {
        out.insert("x-client-platform".to_owned(), p.wire_header_value().to_owned());
    }
    out
}

/// Build the platform and version headers (`x-client-platform`, `x-client-version`),
/// defaulting platform to `'web'` when `platform` is `None` (`client-identity.ts:19-21`).
pub fn client_identity_headers(
    platform: Option<DesktopPlatform>,
    version: &str,
) -> Result<BTreeMap<String, String>, HarnessError> {
    if version.len() > MAX_HEADER_VALUE_BYTES {
        return Err(invalid_input(
            format!("client version <= {MAX_HEADER_VALUE_BYTES} bytes"),
            format!("version_len={}", version.len()),
            "harness-account::client_identity_headers (client-identity.ts:19-21)",
            "bound client version string within MAX_HEADER_VALUE_BYTES",
        ));
    }
    let mut out = BTreeMap::new();
    out.insert(
        "x-client-platform".to_owned(),
        platform
            .map_or("web", DesktopPlatform::wire_header_value)
            .to_owned(),
    );
    out.insert("x-client-version".to_owned(), version.to_owned());
    Ok(out)
}

/// Reduce a caller's UI language to `'zh_CN'` (when primary subtag is `'zh'`) or `'en_US'`
/// (`client-metadata.ts:44-46`).
pub fn platform_wire_locale(locale: &str) -> PlatformWireLocale {
    let primary = locale.split(['-', '_']).next().unwrap_or("");
    if primary.eq_ignore_ascii_case("zh") {
        PlatformWireLocale::ZhCn
    } else {
        PlatformWireLocale::EnUs
    }
}

/// Build the five Platform client identity headers (`x-client-bundle-id` is intentionally empty)
/// (`client-metadata.ts:29-36`).
pub fn platform_client_headers(
    platform: Option<DesktopPlatform>,
    client: &AccountClientMetadata,
) -> Result<BTreeMap<String, String>, HarnessError> {
    let mut out = client_identity_headers(platform, &client.version)?;
    out.insert("x-client-bundle-id".to_owned(), String::new());
    out.insert(
        "x-client-locale".to_owned(),
        platform_wire_locale(&client.locale).as_str().to_owned(),
    );
    out.insert(
        "x-client-timezone-offset".to_owned(),
        client.timezone_offset_seconds.to_string(),
    );
    Ok(out)
}

/// Merge `Cookie` header pairs by case-sensitive name, overriding values in place while
/// preserving insertion order and skipping malformed pairs (`separator < 1`)
/// (`client-metadata.ts:12-22`).
pub fn merge_platform_cookies(base: &str, override_cookies: &str) -> Result<String, HarnessError> {
    let location = "harness-account::merge_platform_cookies (client-metadata.ts:12-22)";
    if base.len() > MAX_COOKIE_HEADER_BYTES || override_cookies.len() > MAX_COOKIE_HEADER_BYTES {
        return Err(invalid_input(
            format!("cookie headers <= {MAX_COOKIE_HEADER_BYTES} bytes each"),
            format!("base_len={}, override_len={}", base.len(), override_cookies.len()),
            location,
            "bound cookie header lengths within MAX_COOKIE_HEADER_BYTES",
        ));
    }
    let mut cookies: Vec<(String, String)> = Vec::new();
    for header in [base, override_cookies] {
        for pair in header.split(';') {
            let Some(separator) = pair.find('=') else {
                continue;
            };
            if separator < 1 {
                continue;
            }
            let name = pair[..separator].trim().to_owned();
            let value = pair[separator + 1..].trim().to_owned();
            if let Some(existing) = cookies.iter_mut().find(|(k, _)| k == &name) {
                existing.1 = value;
            } else {
                if cookies.len() >= MAX_COOKIES {
                    return Err(invalid_input(
                        format!("<= {MAX_COOKIES} distinct cookies"),
                        format!("cookies_len={}", cookies.len() + 1),
                        location,
                        "bound cookie count within MAX_COOKIES",
                    ));
                }
                cookies.push((name, value));
            }
        }
    }
    Ok(cookies
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("; "))
}

// ---------------------------------------------------------------------------
// Logout Retry Pure Decision (`logout.ts`)
// ---------------------------------------------------------------------------

/// Resolved logout retry settings (`logout.ts:6-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogoutRetryPolicy {
    /// Maximum retry attempts after attempt 0 (`attempt` runs `0..=max_retries`).
    pub max_retries: u32,
    /// Base backoff delay in milliseconds (`delay_ms * 2^(attempt - 1)` for `attempt >= 1`).
    pub delay_ms: u64,
    /// Per-request timeout in milliseconds.
    pub request_timeout_ms: u64,
}

/// Compute the pre-attempt delay in milliseconds for `attempt` under [`LogoutRetryPolicy`]
/// (`logout.ts:22-27`).
///
/// - `attempt > policy.max_retries` -> `Ok(None)` (exhausted)
/// - `attempt == 0` -> `Ok(Some(0))` (immediate first attempt)
/// - `1..=policy.max_retries` -> `Ok(Some(policy.delay_ms * 2^(attempt - 1)))` (checked)
pub fn logout_retry_delay_ms(
    policy: &LogoutRetryPolicy,
    attempt: u32,
) -> Result<Option<u64>, HarnessError> {
    let location = "harness-account::logout_retry_delay_ms (logout.ts:22-27)";
    if policy.max_retries > MAX_LOGOUT_RETRIES {
        return Err(invalid_input(
            format!("max_retries <= {MAX_LOGOUT_RETRIES}"),
            format!("max_retries={}", policy.max_retries),
            location,
            "bound max_retries within MAX_LOGOUT_RETRIES",
        ));
    }
    if attempt > policy.max_retries {
        return Ok(None);
    }
    if attempt == 0 {
        return Ok(Some(0));
    }
    let shift = attempt - 1;
    let factor = 1u64.checked_shl(shift).ok_or_else(|| {
        invalid_input(
            "non-overflowing retry backoff shift",
            format!("attempt={attempt}"),
            location,
            "reduce max_retries",
        )
    })?;
    let delay = policy.delay_ms.checked_mul(factor).ok_or_else(|| {
        invalid_input(
            "non-overflowing retry delay in u64 ms",
            format!("delay_ms={}, attempt={attempt}", policy.delay_ms),
            location,
            "reduce delay_ms or max_retries",
        )
    })?;
    Ok(Some(delay))
}

// ---------------------------------------------------------------------------
// DeepSeek Auth Vocabularies, Candidate Order & Destination Binding (`deepseek-auth`)
// ---------------------------------------------------------------------------

/// Way to authenticate a DeepSeek API request (`deepseek-auth/src/types.ts:9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeepSeekAuthKind {
    /// `'api-key'`
    ApiKey,
    /// `'account'`
    Account,
}

impl DeepSeekAuthKind {
    /// Both auth kinds in upstream order (`deepseek-auth/src/types.ts:9`).
    pub const ALL: [Self; 2] = [Self::ApiKey, Self::Account];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::Account => "account",
        }
    }

    /// Parse one wire auth kind.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "api-key" => Some(Self::ApiKey),
            "account" => Some(Self::Account),
            _ => None,
        }
    }
}

impl fmt::Display for DeepSeekAuthKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeepSeekAuthKind {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "api-key or account",
                format!("raw_len={}", s.len()),
                "harness-account::DeepSeekAuthKind::from_str (deepseek-auth/src/types.ts:9)",
                "use api-key or account",
            )
        })
    }
}

/// Billing mode selecting credential preference (`deepseek-auth/src/types.ts:12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeepSeekAuthBilling {
    /// `'auto'`
    #[default]
    Auto,
    /// `'api-key'`
    ApiKey,
    /// `'account'`
    Account,
}

impl DeepSeekAuthBilling {
    /// All 3 billing modes.
    pub const ALL: [Self; 3] = [Self::Auto, Self::ApiKey, Self::Account];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::ApiKey => "api-key",
            Self::Account => "account",
        }
    }

    /// Parse one wire billing mode.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "auto" => Some(Self::Auto),
            "api-key" => Some(Self::ApiKey),
            "account" => Some(Self::Account),
            _ => None,
        }
    }
}

impl fmt::Display for DeepSeekAuthBilling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeepSeekAuthBilling {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "auto, api-key, or account",
                format!("raw_len={}", s.len()),
                "harness-account::DeepSeekAuthBilling::from_str (deepseek-auth/src/types.ts:12)",
                "use auto, api-key, or account",
            )
        })
    }
}

/// Request header an API key is sent in (`deepseek-auth/src/types.ts:15`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeepSeekApiKeyHeader {
    /// `'authorization'` (`Bearer <key>`)
    Authorization,
    /// `'x-api-key'` (bare key)
    XApiKey,
}

impl DeepSeekApiKeyHeader {
    /// Both API-key header modes.
    pub const ALL: [Self; 2] = [Self::Authorization, Self::XApiKey];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::XApiKey => "x-api-key",
        }
    }

    /// Parse one wire header mode.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "authorization" => Some(Self::Authorization),
            "x-api-key" => Some(Self::XApiKey),
            _ => None,
        }
    }
}

impl fmt::Display for DeepSeekApiKeyHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeepSeekApiKeyHeader {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "authorization or x-api-key",
                format!("raw_len={}", s.len()),
                "harness-account::DeepSeekApiKeyHeader::from_str (deepseek-auth/src/types.ts:15)",
                "use authorization or x-api-key",
            )
        })
    }
}

/// Failure codes of `DeepSeekAuthError` (`deepseek-auth/src/index.ts:37-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeepSeekAuthErrorCode {
    /// `'DUPLICATE_CONNECTION'`
    DuplicateConnection,
    /// `'INVALID_CREDENTIAL'`
    InvalidCredential,
    /// `'UNRESOLVED_CONNECTION'`
    UnresolvedConnection,
}

impl DeepSeekAuthErrorCode {
    /// All 3 auth error codes in upstream order (`deepseek-auth/src/index.ts:37-43`).
    pub const ALL: [Self; 3] = [
        Self::DuplicateConnection,
        Self::InvalidCredential,
        Self::UnresolvedConnection,
    ];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DuplicateConnection => "DUPLICATE_CONNECTION",
            Self::InvalidCredential => "INVALID_CREDENTIAL",
            Self::UnresolvedConnection => "UNRESOLVED_CONNECTION",
        }
    }

    /// Parse one wire auth error code.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "DUPLICATE_CONNECTION" => Some(Self::DuplicateConnection),
            "INVALID_CREDENTIAL" => Some(Self::InvalidCredential),
            "UNRESOLVED_CONNECTION" => Some(Self::UnresolvedConnection),
            _ => None,
        }
    }
}

impl fmt::Display for DeepSeekAuthErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeepSeekAuthErrorCode {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "DUPLICATE_CONNECTION, INVALID_CREDENTIAL, or UNRESOLVED_CONNECTION",
                format!("raw_len={}", s.len()),
                "harness-account::DeepSeekAuthErrorCode::from_str (deepseek-auth/src/index.ts:37-43)",
                "use a valid DeepSeekAuthErrorCode value",
            )
        })
    }
}

/// Reason a configured API key cannot travel in an HTTP header (`deepseek-auth/src/index.ts:69-77`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApiKeyRejection {
    /// `'empty'`
    Empty,
    /// `'illegalCharacters'`
    IllegalCharacters,
}

impl ApiKeyRejection {
    /// Both rejection reasons.
    pub const ALL: [Self; 2] = [Self::Empty, Self::IllegalCharacters];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::IllegalCharacters => "illegalCharacters",
        }
    }

    /// Parse one wire rejection reason.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "empty" => Some(Self::Empty),
            "illegalCharacters" => Some(Self::IllegalCharacters),
            _ => None,
        }
    }
}

impl fmt::Display for ApiKeyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApiKeyRejection {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "empty or illegalCharacters",
                format!("raw_len={}", s.len()),
                "harness-account::ApiKeyRejection::from_str (deepseek-auth/src/index.ts:69)",
                "use empty or illegalCharacters",
            )
        })
    }
}

/// Which component of an auth candidate failed to resolve (`deepseek-auth/src/types.ts:113`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeepSeekAuthUnresolvedKind {
    /// `'connection'`
    Connection,
    /// `'deployment'`
    Deployment,
}

impl DeepSeekAuthUnresolvedKind {
    /// Both unresolved categories.
    pub const ALL: [Self; 2] = [Self::Connection, Self::Deployment];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connection => "connection",
            Self::Deployment => "deployment",
        }
    }
}

/// Deployment connection bound to one auth kind (`deepseek-auth/src/types.ts:18-28`).
///
/// `Debug` redacts `base_url` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub struct DeepSeekAuthConnection {
    /// Base URL of the deployment (redacted in `Debug`).
    pub base_url: String,
    /// Credential reference name (defaults to `DEEPSEEK_API_KEY` for API key).
    pub reference: Option<String>,
    /// Owner namespace prefixed to diagnostics.
    pub owner: Option<String>,
}

impl fmt::Debug for DeepSeekAuthConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeepSeekAuthConnection")
            .field("base_url_len", &self.base_url.len())
            .field("reference", &self.reference)
            .field("owner", &self.owner)
            .finish()
    }
}

/// Request destination bound to a deployment (`deepseek-auth/src/types.ts:34`).
///
/// `Debug` redacts paths and URLs to byte lengths.
#[derive(Clone, PartialEq, Eq)]
pub enum DeepSeekAuthDestination {
    /// Relative path appended to deployment origin.
    Path(String),
    /// Absolute URL served only when matching deployment origin without credentials.
    Url(String),
}

impl fmt::Debug for DeepSeekAuthDestination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Path(p) => write!(f, "Path(<{} bytes>)", p.len()),
            Self::Url(u) => write!(f, "Url(<{} bytes>)", u.len()),
        }
    }
}

/// Pure candidate resolution outcome (`deepseek-auth/src/index.ts:165-184`).
///
/// `Debug` redacts `endpoint` to byte length.
#[derive(Clone, PartialEq, Eq)]
pub enum DeepSeekAuthCandidatePlan {
    /// Bound candidate ready for credential lookup.
    Bound {
        /// Credential kind.
        kind: DeepSeekAuthKind,
        /// Resolved absolute endpoint URL (redacted in `Debug`).
        endpoint: String,
        /// Effective credential reference (API key only).
        reference: Option<String>,
        /// Effective owner label (API key only).
        owner: Option<String>,
    },
    /// Unresolved candidate halting authorization if reached.
    Unresolved {
        /// Credential kind.
        kind: DeepSeekAuthKind,
        /// Unresolved source (`connection` or `deployment`).
        unresolved: DeepSeekAuthUnresolvedKind,
        /// Non-secret diagnostic reason.
        reason: String,
    },
}

impl fmt::Debug for DeepSeekAuthCandidatePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bound {
                kind,
                endpoint,
                reference,
                owner,
            } => f
                .debug_struct("Bound")
                .field("kind", kind)
                .field("endpoint_len", &endpoint.len())
                .field("reference", reference)
                .field("owner", owner)
                .finish(),
            Self::Unresolved {
                kind,
                unresolved,
                reason,
            } => f
                .debug_struct("Unresolved")
                .field("kind", kind)
                .field("unresolved", unresolved)
                .field("reason_len", &reason.len())
                .finish(),
        }
    }
}

/// Determine the ordered auth kinds tried by billing policy before `accepts` filtering
/// (`deepseek-auth/src/index.ts:152-162`).
pub fn auth_kind_order(
    billing: DeepSeekAuthBilling,
    route_kind: Option<DeepSeekAuthKind>,
) -> Vec<DeepSeekAuthKind> {
    match billing {
        DeepSeekAuthBilling::ApiKey => vec![DeepSeekAuthKind::ApiKey],
        DeepSeekAuthBilling::Account => vec![DeepSeekAuthKind::Account],
        DeepSeekAuthBilling::Auto => match route_kind {
            Some(DeepSeekAuthKind::Account) => {
                vec![DeepSeekAuthKind::Account, DeepSeekAuthKind::ApiKey]
            }
            Some(DeepSeekAuthKind::ApiKey) => vec![DeepSeekAuthKind::ApiKey],
            None => vec![DeepSeekAuthKind::ApiKey, DeepSeekAuthKind::Account],
        },
    }
}

/// Filter ordered auth kinds to those accepted by the destination (`deepseek-auth/src/index.ts:127`).
pub fn filter_accepted_auth_kinds(
    ordered: &[DeepSeekAuthKind],
    accepts: &[DeepSeekAuthKind],
) -> Vec<DeepSeekAuthKind> {
    ordered
        .iter()
        .copied()
        .filter(|kind| accepts.contains(kind))
        .collect()
}

/// Resolve the unconnected default deployment for `kind` using a caller-injected
/// `DEEPSEEK_BASE_URL` value (never reads process environment) (`deepseek-auth/src/index.ts:187-199`).
pub fn resolve_unconnected_connection(
    kind: DeepSeekAuthKind,
    deepseek_base_url_env: Option<&str>,
) -> Result<DeepSeekAuthConnection, HarnessError> {
    let location = "harness-account::resolve_unconnected_connection (deepseek-auth/src/index.ts:187-199)";
    if kind == DeepSeekAuthKind::ApiKey {
        return Ok(DeepSeekAuthConnection {
            base_url: OFFICIAL_BASE_URL.to_owned(),
            reference: None,
            owner: None,
        });
    }
    let Some(configured) = deepseek_base_url_env.filter(|v| !v.is_empty()) else {
        return Ok(DeepSeekAuthConnection {
            base_url: OFFICIAL_BASE_URL.to_owned(),
            reference: None,
            owner: None,
        });
    };
    let Some(url) = parse_http_url_bounded(configured) else {
        return Err(invalid_input(
            format!("{DEEPSEEK_BASE_URL_ENV} must be an HTTP(S) URL without credentials"),
            format!("env_len={}", configured.len()),
            location,
            "configure DEEPSEEK_BASE_URL as an http:// or https:// URL without embedded credentials",
        ));
    };
    if url.has_credentials {
        return Err(invalid_input(
            format!("{DEEPSEEK_BASE_URL_ENV} must be an HTTP(S) URL without credentials"),
            "credentials present in URL",
            location,
            "remove username/password from DEEPSEEK_BASE_URL",
        ));
    }
    Ok(DeepSeekAuthConnection {
        base_url: configured.to_owned(),
        reference: None,
        owner: None,
    })
}

/// Bind one auth kind and its deployment connection to `destination` (`deepseek-auth/src/index.ts:165-184`).
///
/// Returns `None` when `destination` is an absolute URL whose origin differs from `connection.base_url`
/// or that embeds credentials (meaning this kind does not serve the destination).
pub fn bind_auth_destination(
    kind: DeepSeekAuthKind,
    connection: &DeepSeekAuthConnection,
    destination: &DeepSeekAuthDestination,
    consumer: &str,
) -> Option<DeepSeekAuthCandidatePlan> {
    let Some(deployment) = parse_http_url_bounded(&connection.base_url) else {
        return Some(DeepSeekAuthCandidatePlan::Unresolved {
            kind,
            unresolved: DeepSeekAuthUnresolvedKind::Connection,
            reason: "invalid deployment baseURL".to_owned(),
        });
    };
    let deployment_origin = deployment.normalized_origin();
    let endpoint = match destination {
        DeepSeekAuthDestination::Path(path) => {
            if path.len() > MAX_URL_BYTES {
                return Some(DeepSeekAuthCandidatePlan::Unresolved {
                    kind,
                    unresolved: DeepSeekAuthUnresolvedKind::Connection,
                    reason: "destination path exceeds MAX_URL_BYTES".to_owned(),
                });
            }
            format!("{deployment_origin}{path}")
        }
        DeepSeekAuthDestination::Url(url_str) => {
            let Some(dest_url) = parse_http_url_bounded(url_str) else {
                return Some(DeepSeekAuthCandidatePlan::Unresolved {
                    kind,
                    unresolved: DeepSeekAuthUnresolvedKind::Connection,
                    reason: "invalid destination URL".to_owned(),
                });
            };
            if dest_url.normalized_origin() != deployment_origin || dest_url.has_credentials {
                return None;
            }
            url_str.clone()
        }
    };

    match kind {
        DeepSeekAuthKind::ApiKey => Some(DeepSeekAuthCandidatePlan::Bound {
            kind,
            endpoint,
            reference: Some(
                connection
                    .reference
                    .clone()
                    .unwrap_or_else(|| DEEPSEEK_API_KEY_REF.to_owned()),
            ),
            owner: Some(
                connection
                    .owner
                    .clone()
                    .unwrap_or_else(|| consumer.to_owned()),
            ),
        }),
        DeepSeekAuthKind::Account => Some(DeepSeekAuthCandidatePlan::Bound {
            kind,
            endpoint,
            reference: None,
            owner: None,
        }),
    }
}

/// Plan ordered auth candidates for one request given explicit/connected overrides and
/// caller-injected `DEEPSEEK_BASE_URL` (`deepseek-auth/src/index.ts:126-199`).
#[allow(clippy::too_many_arguments)]
pub fn plan_auth_candidates(
    billing: DeepSeekAuthBilling,
    route_kind: Option<DeepSeekAuthKind>,
    accepts: &[DeepSeekAuthKind],
    destination: &DeepSeekAuthDestination,
    consumer: &str,
    api_key_connection: Option<&DeepSeekAuthConnection>,
    account_connection: Option<&DeepSeekAuthConnection>,
    deepseek_base_url_env: Option<&str>,
) -> Vec<DeepSeekAuthCandidatePlan> {
    let ordered = filter_accepted_auth_kinds(&auth_kind_order(billing, route_kind), accepts);
    let mut plans = Vec::new();
    for kind in ordered {
        let override_conn = match kind {
            DeepSeekAuthKind::ApiKey => api_key_connection,
            DeepSeekAuthKind::Account => account_connection,
        };
        let resolved = match override_conn {
            Some(c) => Ok(c.clone()),
            None => resolve_unconnected_connection(kind, deepseek_base_url_env),
        };
        match resolved {
            Ok(conn) => {
                if let Some(plan) = bind_auth_destination(kind, &conn, destination, consumer) {
                    plans.push(plan);
                }
            }
            Err(_) => {
                plans.push(DeepSeekAuthCandidatePlan::Unresolved {
                    kind,
                    unresolved: DeepSeekAuthUnresolvedKind::Deployment,
                    reason: format!(
                        "{DEEPSEEK_BASE_URL_ENV} must be an HTTP(S) URL without credentials"
                    ),
                });
            }
        }
    }
    plans
}

/// Format the non-secret diagnostic message for an unusable API key (`deepseek-auth/src/index.ts:69-77`).
///
/// The raw key never enters this function or its return string.
pub fn format_unusable_key_message(reason: ApiKeyRejection, owner: &str, reference: &str) -> String {
    match reason {
        ApiKeyRejection::Empty => format!(
            "{owner}: the API key resolved from {reference} is blank; set {reference} to the raw key (the web Models page writes it) or export it in the launching environment"
        ),
        ApiKeyRejection::IllegalCharacters => format!(
            "{owner}: the API key resolved from {reference} contains characters no HTTP header can carry; set {reference} to the raw key alone (the web Models page writes it)"
        ),
    }
}

// ---------------------------------------------------------------------------
// DeepSeek Chat Import: Format, Vocabularies, parseExportTime (`deepseek-chat-import`)
// ---------------------------------------------------------------------------

/// Message role in exported chat sessions (`deepseek-chat-import/src/format.ts:44`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExportMessageRole {
    /// `'USER'`
    User,
    /// `'ASSISTANT'`
    Assistant,
}

impl ExportMessageRole {
    /// Both roles in upstream order (`format.ts:44`).
    pub const ALL: [Self; 2] = [Self::User, Self::Assistant];

    /// Stable wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "USER",
            Self::Assistant => "ASSISTANT",
        }
    }

    /// Parse one wire role string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "USER" => Some(Self::User),
            "ASSISTANT" => Some(Self::Assistant),
            _ => None,
        }
    }
}

impl fmt::Display for ExportMessageRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExportMessageRole {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "USER or ASSISTANT",
                format!("raw_len={}", s.len()),
                "harness-account::ExportMessageRole::from_str (format.ts:44)",
                "use USER or ASSISTANT",
            )
        })
    }
}

/// The 12 known fragment types mapped by the chat-import parser (`format.ts:98-117`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KnownFragmentType {
    /// `'REQUEST'`
    Request,
    /// `'RESPONSE'`
    Response,
    /// `'THINK'`
    Think,
    /// `'TEMPLATE_RESPONSE'`
    TemplateResponse,
    /// `'TOOL_SEARCH'`
    ToolSearch,
    /// `'TOOL_OPEN'`
    ToolOpen,
    /// `'TOOL_FIND'`
    ToolFind,
    /// `'READ_LINK'`
    ReadLink,
    /// `'TOOL_IMAGE_SEARCH'`
    ToolImageSearch,
    /// `'PARTIAL_FILE_READ'`
    PartialFileRead,
    /// `'TIP'`
    Tip,
    /// `'FILE'`
    File,
}

impl KnownFragmentType {
    /// All 12 known fragment types in upstream declaration order (`format.ts:98-117`).
    pub const ALL: [Self; 12] = [
        Self::Request,
        Self::Response,
        Self::Think,
        Self::TemplateResponse,
        Self::ToolSearch,
        Self::ToolOpen,
        Self::ToolFind,
        Self::ReadLink,
        Self::ToolImageSearch,
        Self::PartialFileRead,
        Self::Tip,
        Self::File,
    ];

    /// Stable wire string (`format.ts:98-117`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "REQUEST",
            Self::Response => "RESPONSE",
            Self::Think => "THINK",
            Self::TemplateResponse => "TEMPLATE_RESPONSE",
            Self::ToolSearch => "TOOL_SEARCH",
            Self::ToolOpen => "TOOL_OPEN",
            Self::ToolFind => "TOOL_FIND",
            Self::ReadLink => "READ_LINK",
            Self::ToolImageSearch => "TOOL_IMAGE_SEARCH",
            Self::PartialFileRead => "PARTIAL_FILE_READ",
            Self::Tip => "TIP",
            Self::File => "FILE",
        }
    }

    /// Parse one wire fragment type string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "REQUEST" => Some(Self::Request),
            "RESPONSE" => Some(Self::Response),
            "THINK" => Some(Self::Think),
            "TEMPLATE_RESPONSE" => Some(Self::TemplateResponse),
            "TOOL_SEARCH" => Some(Self::ToolSearch),
            "TOOL_OPEN" => Some(Self::ToolOpen),
            "TOOL_FIND" => Some(Self::ToolFind),
            "READ_LINK" => Some(Self::ReadLink),
            "TOOL_IMAGE_SEARCH" => Some(Self::ToolImageSearch),
            "PARTIAL_FILE_READ" => Some(Self::PartialFileRead),
            "TIP" => Some(Self::Tip),
            "FILE" => Some(Self::File),
            _ => None,
        }
    }
}

impl fmt::Display for KnownFragmentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for KnownFragmentType {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "one of the 12 KnownFragmentType values",
                format!("raw_len={}", s.len()),
                "harness-account::KnownFragmentType::from_str (format.ts:98-117)",
                "use a known chat export fragment type",
            )
        })
    }
}

/// Whole-import failure reasons (`deepseek-chat-import/src/types.ts:13-37`, 15 upstream variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeepseekChatImportFailureReason {
    /// `'too-large'`
    TooLarge,
    /// `'unreadable-archive'`
    UnreadableArchive,
    /// `'missing-manifest'`
    MissingManifest,
    /// `'missing-index'`
    MissingIndex,
    /// `'unsupported-version'`
    UnsupportedVersion,
    /// `'no-conversations'`
    NoConversations,
    /// `'workspace-not-found'`
    WorkspaceNotFound,
    /// `'busy'`
    Busy,
    /// `'signed-out'`
    SignedOut,
    /// `'no-chat-account'`
    NoChatAccount,
    /// `'account-request-failed'`
    AccountRequestFailed,
    /// `'export-failed'`
    ExportFailed,
    /// `'export-timeout'`
    ExportTimeout,
    /// `'download-failed'`
    DownloadFailed,
    /// `'staging-failed'`
    StagingFailed,
}

impl DeepseekChatImportFailureReason {
    /// All 15 failure reasons in upstream declaration order (`deepseek-chat-import/src/types.ts:13-37`).
    pub const ALL: [Self; 15] = [
        Self::TooLarge,
        Self::UnreadableArchive,
        Self::MissingManifest,
        Self::MissingIndex,
        Self::UnsupportedVersion,
        Self::NoConversations,
        Self::WorkspaceNotFound,
        Self::Busy,
        Self::SignedOut,
        Self::NoChatAccount,
        Self::AccountRequestFailed,
        Self::ExportFailed,
        Self::ExportTimeout,
        Self::DownloadFailed,
        Self::StagingFailed,
    ];

    /// Stable wire string (`deepseek-chat-import/src/types.ts:13-37`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TooLarge => "too-large",
            Self::UnreadableArchive => "unreadable-archive",
            Self::MissingManifest => "missing-manifest",
            Self::MissingIndex => "missing-index",
            Self::UnsupportedVersion => "unsupported-version",
            Self::NoConversations => "no-conversations",
            Self::WorkspaceNotFound => "workspace-not-found",
            Self::Busy => "busy",
            Self::SignedOut => "signed-out",
            Self::NoChatAccount => "no-chat-account",
            Self::AccountRequestFailed => "account-request-failed",
            Self::ExportFailed => "export-failed",
            Self::ExportTimeout => "export-timeout",
            Self::DownloadFailed => "download-failed",
            Self::StagingFailed => "staging-failed",
        }
    }

    /// Parse one wire failure reason string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "too-large" => Some(Self::TooLarge),
            "unreadable-archive" => Some(Self::UnreadableArchive),
            "missing-manifest" => Some(Self::MissingManifest),
            "missing-index" => Some(Self::MissingIndex),
            "unsupported-version" => Some(Self::UnsupportedVersion),
            "no-conversations" => Some(Self::NoConversations),
            "workspace-not-found" => Some(Self::WorkspaceNotFound),
            "busy" => Some(Self::Busy),
            "signed-out" => Some(Self::SignedOut),
            "no-chat-account" => Some(Self::NoChatAccount),
            "account-request-failed" => Some(Self::AccountRequestFailed),
            "export-failed" => Some(Self::ExportFailed),
            "export-timeout" => Some(Self::ExportTimeout),
            "download-failed" => Some(Self::DownloadFailed),
            "staging-failed" => Some(Self::StagingFailed),
            _ => None,
        }
    }
}

impl fmt::Display for DeepseekChatImportFailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DeepseekChatImportFailureReason {
    type Err = HarnessError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            invalid_input(
                "one of the 15 DeepseekChatImportFailureReason values",
                format!("raw_len={}", s.len()),
                "harness-account::DeepseekChatImportFailureReason::from_str (types.ts:13-37)",
                "use a valid DeepseekChatImportFailureReason value",
            )
        })
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parse an export RFC 3339 timestamp string into non-negative safe-integer Unix epoch
/// milliseconds (`deepseek-chat-import/src/format.ts:143-146`).
pub fn parse_export_time(value: &str) -> Option<i64> {
    let parsed = parse_rfc3339_datetime(value)?;
    let days = days_from_civil(parsed.year, parsed.month, parsed.day);
    let day_secs = days.checked_mul(86_400)?;
    let tod_secs = i64::from(parsed.hour) * 3_600
        + i64::from(parsed.minute) * 60
        + i64::from(parsed.second);
    let utc_secs = day_secs
        .checked_add(tod_secs)?
        .checked_sub(parsed.offset_seconds)?;
    let epoch_ms = utc_secs
        .checked_mul(1_000)?
        .checked_add(i64::from(parsed.millis))?;
    if (0..=MAX_SAFE_INTEGER_I64).contains(&epoch_ms) {
        Some(epoch_ms)
    } else {
        None
    }
}

/// Validated `manifest.json` (`format.ts:14`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExportManifest {
    /// Declared `export_format_version`.
    pub export_format_version: f64,
}

/// Validate `manifest.json` (`format.ts:14`).
pub fn parse_export_manifest(value: &JsonValue) -> Result<ExportManifest, HarnessError> {
    let location = "harness-account::parse_export_manifest (format.ts:14)";
    let version = value
        .as_object()
        .and_then(|o| o.get("export_format_version"))
        .and_then(json_as_finite_f64)
        .ok_or_else(|| {
            invalid_input(
                "manifest object with finite numeric export_format_version",
                format!("kind={}", value.kind_name()),
                location,
                "supply a valid manifest.json object",
            )
        })?;
    Ok(ExportManifest {
        export_format_version: version,
    })
}

/// One validated `chat_session_index.json` row (`format.ts:31-38`).
#[derive(Clone, PartialEq, Eq)]
pub struct ExportSessionIndexRow {
    /// Non-empty conversation id (redacted in `Debug`).
    pub id: String,
    /// `inserted_at` epoch milliseconds.
    pub inserted_at: i64,
    /// `updated_at` epoch milliseconds.
    pub updated_at: i64,
}

impl fmt::Debug for ExportSessionIndexRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportSessionIndexRow")
            .field("id_len", &self.id.len())
            .field("inserted_at", &self.inserted_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Validate `chat_session_index.json` (`format.ts:31-38`).
pub fn parse_export_session_index(
    value: &JsonValue,
) -> Result<Vec<ExportSessionIndexRow>, HarnessError> {
    let location = "harness-account::parse_export_session_index (format.ts:31-38)";
    let Some(items) = value.as_array() else {
        return Err(invalid_input(
            "array of export session index rows",
            format!("kind={}", value.kind_name()),
            location,
            "supply a JSON array for chat_session_index.json",
        ));
    };
    if items.len() > MAX_EXPORT_ITEMS {
        return Err(invalid_input(
            format!("<= {MAX_EXPORT_ITEMS} session index rows"),
            format!("len={}", items.len()),
            location,
            "bound index row count within MAX_EXPORT_ITEMS",
        ));
    }
    let mut rows = Vec::with_capacity(items.len());
    for item in items {
        let Some(obj) = item.as_object() else {
            return Err(invalid_input(
                "session index row object",
                format!("kind={}", item.kind_name()),
                location,
                "supply object rows with id, inserted_at, updated_at",
            ));
        };
        let Some(id) = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty() && s.len() <= MAX_BRANDED_ID_BYTES)
        else {
            return Err(invalid_input(
                "non-empty bounded string id",
                "missing or invalid id",
                location,
                "provide a non-empty conversation id",
            ));
        };
        let Some(inserted_at) = obj
            .get("inserted_at")
            .and_then(JsonValue::as_str)
            .and_then(parse_export_time)
        else {
            return Err(invalid_input(
                "valid RFC3339 inserted_at timestamp",
                "invalid inserted_at",
                location,
                "provide a valid RFC3339 UTC timestamp",
            ));
        };
        let Some(updated_at) = obj
            .get("updated_at")
            .and_then(JsonValue::as_str)
            .and_then(parse_export_time)
        else {
            return Err(invalid_input(
                "valid RFC3339 updated_at timestamp",
                "invalid updated_at",
                location,
                "provide a valid RFC3339 UTC timestamp",
            ));
        };
        rows.push(ExportSessionIndexRow {
            id: id.to_owned(),
            inserted_at,
            updated_at,
        });
    }
    Ok(rows)
}

/// One validated message node in `chat_sessions/{id}.json` (`format.ts:41-48`).
#[derive(Clone, PartialEq)]
pub struct ExportMessage {
    /// Non-negative integer message id.
    pub id: i64,
    /// Optional non-negative parent message id.
    pub parent_id: Option<i64>,
    /// Message role (`USER` or `ASSISTANT`).
    pub role: ExportMessageRole,
    /// Message status string.
    pub status: String,
    /// Raw `inserted_at` string.
    pub inserted_at: String,
    /// Fragment envelopes (each verified to be an object with string `type`).
    pub fragments: Vec<JsonValue>,
}

impl fmt::Debug for ExportMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportMessage")
            .field("id", &self.id)
            .field("parent_id", &self.parent_id)
            .field("role", &self.role)
            .field("status", &self.status)
            .field("fragments_len", &self.fragments.len())
            .finish()
    }
}

/// Validated `chat_sessions/{id}.json` conversation file (`format.ts:55-61`).
#[derive(Clone, PartialEq)]
pub struct ExportSessionFile {
    /// Non-empty conversation id (redacted in `Debug`).
    pub id: String,
    /// Optional title (redacted in `Debug`).
    pub title: Option<String>,
    /// Optional current leaf message id.
    pub current_message_id: Option<i64>,
    /// Raw `inserted_at` string.
    pub inserted_at: String,
    /// Message tree nodes.
    pub messages: Vec<ExportMessage>,
}

impl fmt::Debug for ExportSessionFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportSessionFile")
            .field("id_len", &self.id.len())
            .field("title_len", &self.title.as_ref().map(String::len))
            .field("current_message_id", &self.current_message_id)
            .field("messages_len", &self.messages.len())
            .finish()
    }
}

fn non_negative_int(v: &JsonValue) -> Option<i64> {
    json_as_safe_int(v).filter(|&n| n >= 0)
}

/// Validate `chat_sessions/{id}.json` (`format.ts:41-61`).
pub fn parse_export_session_file(value: &JsonValue) -> Result<ExportSessionFile, HarnessError> {
    let location = "harness-account::parse_export_session_file (format.ts:41-61)";
    let bad = |expected: &'static str| {
        invalid_input(
            expected,
            "malformed export session file",
            location,
            "supply a valid export_format_version 3 session JSON object",
        )
    };
    let Some(obj) = value.as_object() else {
        return Err(bad("export session object"));
    };
    let Some(id) = obj
        .get("id")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_BRANDED_ID_BYTES)
    else {
        return Err(bad("non-empty string id"));
    };
    let title = match obj.get("title") {
        Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) => Some(s.clone()),
        _ => return Err(bad("nullable string title")),
    };
    let current_message_id = match obj.get("current_message_id") {
        None | Some(JsonValue::Null) => None,
        Some(v) => Some(non_negative_int(v).ok_or_else(|| bad("non-negative integer current_message_id"))?),
    };
    let Some(inserted_at) = obj.get("inserted_at").and_then(JsonValue::as_str) else {
        return Err(bad("string inserted_at"));
    };
    let Some(raw_messages) = obj.get("messages").and_then(JsonValue::as_array) else {
        return Err(bad("array messages"));
    };
    if raw_messages.len() > MAX_EXPORT_ITEMS {
        return Err(bad("messages count within MAX_EXPORT_ITEMS"));
    }
    let mut messages = Vec::with_capacity(raw_messages.len());
    for raw_msg in raw_messages {
        let Some(m_obj) = raw_msg.as_object() else {
            return Err(bad("message object"));
        };
        let Some(msg_id) = m_obj.get("id").and_then(non_negative_int) else {
            return Err(bad("non-negative integer message id"));
        };
        let parent_id = match m_obj.get("parent_id") {
            Some(JsonValue::Null) => None,
            Some(v) => Some(non_negative_int(v).ok_or_else(|| bad("non-negative integer parent_id"))?),
            None => return Err(bad("nullable parent_id")),
        };
        let Some(role) = m_obj
            .get("role")
            .and_then(JsonValue::as_str)
            .and_then(ExportMessageRole::parse)
        else {
            return Err(bad("USER or ASSISTANT role"));
        };
        let Some(status) = m_obj.get("status").and_then(JsonValue::as_str) else {
            return Err(bad("string status"));
        };
        let Some(msg_inserted) = m_obj.get("inserted_at").and_then(JsonValue::as_str) else {
            return Err(bad("string inserted_at"));
        };
        let Some(raw_frags) = m_obj.get("fragments").and_then(JsonValue::as_array) else {
            return Err(bad("array fragments"));
        };
        if raw_frags.len() > MAX_EXPORT_FRAGMENTS {
            return Err(bad("fragments count within MAX_EXPORT_FRAGMENTS"));
        }
        let mut fragments = Vec::with_capacity(raw_frags.len());
        for frag in raw_frags {
            let has_type = frag
                .as_object()
                .and_then(|o| o.get("type"))
                .and_then(JsonValue::as_str)
                .is_some();
            if !has_type {
                return Err(bad("fragment object with string type"));
            }
            fragments.push(frag.clone());
        }
        messages.push(ExportMessage {
            id: msg_id,
            parent_id,
            role,
            status: status.to_owned(),
            inserted_at: msg_inserted.to_owned(),
            fragments,
        });
    }
    Ok(ExportSessionFile {
        id: id.to_owned(),
        title,
        current_message_id,
        inserted_at: inserted_at.to_owned(),
        messages,
    })
}

fn validate_optional_text(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<(), ()> {
    match obj.get(key) {
        None | Some(JsonValue::Null) | Some(JsonValue::String(_)) => Ok(()),
        Some(_) => Err(()),
    }
}

fn validate_optional_stage(obj: &BTreeMap<String, JsonValue>, key: &str) -> Result<(), ()> {
    match obj.get(key) {
        None | Some(JsonValue::Null) => Ok(()),
        Some(v) if json_as_safe_int(v).is_some() => Ok(()),
        Some(_) => Err(()),
    }
}

/// Validate a fragment envelope if its `type` is one of the 12 [`KnownFragmentType`] variants;
/// unknown types return `Ok(None)` unchecked (`format.ts:98-135`).
pub fn validate_known_fragment(
    fragment: &JsonValue,
) -> Result<Option<KnownFragmentType>, HarnessError> {
    let location = "harness-account::validate_known_fragment (format.ts:98-135)";
    let bad = |expected: &'static str| {
        invalid_input(
            expected,
            "malformed known fragment",
            location,
            "supply required fields for the declared fragment type",
        )
    };
    let Some(obj) = fragment.as_object() else {
        return Err(bad("fragment object"));
    };
    let Some(ty_str) = obj.get("type").and_then(JsonValue::as_str) else {
        return Err(bad("string fragment type"));
    };
    let Some(kind) = KnownFragmentType::parse(ty_str) else {
        return Ok(None);
    };

    let valid: Result<(), ()> = match kind {
        KnownFragmentType::Request
        | KnownFragmentType::Response
        | KnownFragmentType::TemplateResponse
        | KnownFragmentType::Tip => obj
            .get("content")
            .and_then(JsonValue::as_str)
            .map(|_| ())
            .ok_or(()),
        KnownFragmentType::Think => {
            if obj.get("content").and_then(JsonValue::as_str).is_none() {
                Err(())
            } else {
                match obj.get("elapsed_secs") {
                    None | Some(JsonValue::Null) => Ok(()),
                    Some(v) if json_as_finite_f64(v).is_some_and(|n| n >= 0.0) => Ok(()),
                    Some(_) => Err(()),
                }
            }
        }
        KnownFragmentType::ToolSearch => (|| {
            let queries = obj.get("queries").and_then(JsonValue::as_array).ok_or(())?;
            if queries.len() > MAX_EXPORT_FRAGMENTS
                || queries.iter().any(|q| q.as_str().is_none())
            {
                return Err(());
            }
            let results = obj.get("results").and_then(JsonValue::as_array).ok_or(())?;
            if results.len() > MAX_EXPORT_FRAGMENTS {
                return Err(());
            }
            for r in results {
                let r_obj = r.as_object().ok_or(())?;
                if r_obj.get("url").and_then(JsonValue::as_str).is_none() {
                    return Err(());
                }
                validate_optional_text(r_obj, "title")?;
                validate_optional_text(r_obj, "snippet")?;
                validate_optional_text(r_obj, "published_at")?;
            }
            if let Some(st) = obj.get("status") {
                if st.as_str().is_none() {
                    return Err(());
                }
            }
            validate_optional_stage(obj, "stage_id")
        })(),
        KnownFragmentType::ToolOpen => (|| {
            obj.get("status").and_then(JsonValue::as_str).ok_or(())?;
            match obj.get("url") {
                Some(JsonValue::Null) | Some(JsonValue::String(_)) => {}
                _ => return Err(()),
            }
            validate_optional_text(obj, "title")?;
            validate_optional_stage(obj, "stage_id")
        })(),
        KnownFragmentType::ToolFind => (|| {
            obj.get("status").and_then(JsonValue::as_str).ok_or(())?;
            if let Some(p) = obj.get("pattern") {
                if p.as_str().is_none() {
                    return Err(());
                }
            }
            validate_optional_stage(obj, "stage_id")
        })(),
        KnownFragmentType::ReadLink => (|| {
            let results = obj.get("results").and_then(JsonValue::as_array).ok_or(())?;
            if results.len() > MAX_EXPORT_FRAGMENTS {
                return Err(());
            }
            for r in results {
                let r_obj = r.as_object().ok_or(())?;
                validate_optional_text(r_obj, "url")?;
                validate_optional_text(r_obj, "title")?;
            }
            Ok(())
        })(),
        KnownFragmentType::ToolImageSearch => (|| {
            obj.get("status").and_then(JsonValue::as_str).ok_or(())?;
            let results = obj.get("results").and_then(JsonValue::as_array).ok_or(())?;
            if results.len() > MAX_EXPORT_FRAGMENTS {
                return Err(());
            }
            validate_optional_stage(obj, "stage_id")
        })(),
        KnownFragmentType::PartialFileRead => obj
            .get("ratio")
            .and_then(json_as_finite_f64)
            .map(|_| ())
            .ok_or(()),
        KnownFragmentType::File => (|| {
            let files = obj.get("files").and_then(JsonValue::as_array).ok_or(())?;
            if files.len() > MAX_EXPORT_FRAGMENTS {
                return Err(());
            }
            for f in files {
                let f_obj = f.as_object().ok_or(())?;
                f_obj.get("id").and_then(JsonValue::as_str).ok_or(())?;
                f_obj.get("file_name").and_then(JsonValue::as_str).ok_or(())?;
                if let Some(sz) = f_obj.get("file_size") {
                    non_negative_int(sz).ok_or(())?;
                }
                f_obj.get("is_image").and_then(JsonValue::as_bool).ok_or(())?;
                match f_obj.get("export_path") {
                    Some(JsonValue::Null) | Some(JsonValue::String(_)) => {}
                    _ => return Err(()),
                }
            }
            Ok(())
        })(),
    };

    valid.map(|()| Some(kind)).map_err(|()| bad("valid known fragment fields"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_is_empty_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(ACCOUNT_TOKEN_HEADER, "x-dsh-auth-token");
        assert_eq!(PLATFORM_ANSWER_MAX_BODY_BYTES, 65_536);
        assert_eq!(ACCOUNT_UNAUTHORIZED_CODE, 40_003);
        assert_eq!(OFFICIAL_BASE_URL, "https://api.deepseek.com");
        assert_eq!(SUPPORTED_EXPORT_FORMAT_VERSION, 3);
        assert_eq!(UPLOAD_PATH, "/api/deepseek-chat-import/archive");
        assert_eq!(UPLOAD_ROUTE, "api/deepseek-chat-import/archive");
        assert_eq!(ACCOUNT_PATH, "/api/deepseek-chat-import/account");
        assert_eq!(ACCOUNT_ROUTE, "api/deepseek-chat-import/account");
    }

    #[test]
    fn all_closed_vocabularies_roundtrip() {
        assert_eq!(SignInErrorCode::ALL.len(), 5);
        for v in SignInErrorCode::ALL {
            assert_eq!(v.as_str().parse::<SignInErrorCode>().unwrap(), v);
        }
        assert_eq!(SignInAttemptPhase::ALL.len(), 8);
        for v in SignInAttemptPhase::ALL {
            assert_eq!(v.as_str().parse::<SignInAttemptPhase>().unwrap(), v);
        }
        assert_eq!(AccountViewStatus::ALL.len(), 2);
        for v in AccountViewStatus::ALL {
            assert_eq!(v.as_str().parse::<AccountViewStatus>().unwrap(), v);
        }
        assert_eq!(AccountUpdateType::ALL.len(), 2);
        for v in AccountUpdateType::ALL {
            assert_eq!(v.as_str().parse::<AccountUpdateType>().unwrap(), v);
        }
        assert_eq!(AccountCurrency::ALL.len(), 2);
        for v in AccountCurrency::ALL {
            assert_eq!(v.as_str().parse::<AccountCurrency>().unwrap(), v);
        }
        assert_eq!(AccountNotificationEvent::ALL.len(), 3);
        for v in AccountNotificationEvent::ALL {
            assert_eq!(v.as_str().parse::<AccountNotificationEvent>().unwrap(), v);
        }
        assert_eq!(AccountNotificationActionStyle::ALL.len(), 2);
        for v in AccountNotificationActionStyle::ALL {
            assert_eq!(v.as_str().parse::<AccountNotificationActionStyle>().unwrap(), v);
        }
        assert_eq!(ChatHistoryExportRequestOutcome::ALL.len(), 3);
        for v in ChatHistoryExportRequestOutcome::ALL {
            assert_eq!(v.as_str().parse::<ChatHistoryExportRequestOutcome>().unwrap(), v);
        }
        assert_eq!(ChatHistoryExportStatus::ALL.len(), 7);
        for v in ChatHistoryExportStatus::ALL {
            assert_eq!(v.as_str().parse::<ChatHistoryExportStatus>().unwrap(), v);
        }
        assert_eq!(DeepSeekAuthKind::ALL.len(), 2);
        for v in DeepSeekAuthKind::ALL {
            assert_eq!(v.as_str().parse::<DeepSeekAuthKind>().unwrap(), v);
        }
        assert_eq!(DeepSeekAuthBilling::ALL.len(), 3);
        for v in DeepSeekAuthBilling::ALL {
            assert_eq!(v.as_str().parse::<DeepSeekAuthBilling>().unwrap(), v);
        }
        assert_eq!(DeepSeekApiKeyHeader::ALL.len(), 2);
        for v in DeepSeekApiKeyHeader::ALL {
            assert_eq!(v.as_str().parse::<DeepSeekApiKeyHeader>().unwrap(), v);
        }
        assert_eq!(DeepSeekAuthErrorCode::ALL.len(), 3);
        for v in DeepSeekAuthErrorCode::ALL {
            assert_eq!(v.as_str().parse::<DeepSeekAuthErrorCode>().unwrap(), v);
        }
        assert_eq!(KnownFragmentType::ALL.len(), 12);
        for v in KnownFragmentType::ALL {
            assert_eq!(v.as_str().parse::<KnownFragmentType>().unwrap(), v);
        }
        assert_eq!(DeepseekChatImportFailureReason::ALL.len(), 15);
        for v in DeepseekChatImportFailureReason::ALL {
            assert_eq!(
                v.as_str().parse::<DeepseekChatImportFailureReason>().unwrap(),
                v
            );
        }
    }

    #[test]
    fn branded_ids_enforce_bounds_and_redact_debug() {
        assert!(SignInAttemptId::new("").is_err());
        assert!(AccountUserId::new("u".repeat(MAX_BRANDED_ID_BYTES + 1)).is_err());
        assert!(AccountNotificationId::new("").is_err());

        let a = SignInAttemptId::new("attempt-secret-42").unwrap();
        let u = AccountUserId::new("user-secret-99").unwrap();
        let n = AccountNotificationId::new("notif-secret-7").unwrap();
        assert!(!format!("{a:?}").contains("attempt-secret"));
        assert!(!format!("{u:?}").contains("user-secret"));
        assert!(!format!("{n:?}").contains("notif-secret"));
    }

    #[test]
    fn origin_login_origin_and_browser_url_validation() {
        assert_eq!(
            platform_origin(
                "https://platform.deepseek.com:443/",
                false,
                PlatformOriginField::PlatformOrigin
            )
            .unwrap(),
            "https://platform.deepseek.com"
        );
        assert!(platform_origin(
            "http://127.0.0.1:8080",
            false,
            PlatformOriginField::HarnessOrigin
        )
        .is_err());
        assert_eq!(
            platform_origin(
                "http://127.0.0.1:8080/",
                true,
                PlatformOriginField::HarnessOrigin
            )
            .unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            platform_origin("http://[::1]:3000", true, PlatformOriginField::PlatformOrigin).unwrap(),
            "http://[::1]:3000"
        );
        // Reject credentials, path, search, hash
        for bad in [
            "https://user:pass@platform.deepseek.com",
            "https://platform.deepseek.com/api",
            "https://platform.deepseek.com/?a=1",
            "https://platform.deepseek.com/#frag",
            "http://example.com",
        ] {
            let err =
                platform_origin(bad, true, PlatformOriginField::PlatformOrigin).unwrap_err();
            assert!(!err.to_string().contains("user:pass"));
            assert!(!err.to_string().contains("platform.deepseek.com"));
        }

        // login_origin
        assert_eq!(login_origin("http://localhost:8080/").unwrap(), "http://localhost:8080");
        assert_eq!(login_origin("http://localhost:80").unwrap(), "http://localhost:80");
        assert_eq!(login_origin("http://[::1]:09000").unwrap(), "http://[::1]:9000");
        for bad in [
            "http://localhost:0",
            "http://localhost",
            "https://localhost:8080",
            "http://localhost:8080/cb",
            "http://127.0.0.1:8080?x=1",
            "http://example.com:8080",
            "http://localhost:99999",
        ] {
            assert_eq!(login_origin(bad).unwrap_err().code, SignInErrorCode::Protocol);
        }

        // browser_url
        assert_eq!(
            browser_url(
                "https://platform.deepseek.com/auth?code=1",
                "https://platform.deepseek.com",
                "/auth",
                false
            )
            .unwrap(),
            "https://platform.deepseek.com/auth?code=1"
        );
        // rewrite_origin maps HTTPS only
        assert_eq!(
            browser_url(
                "https://other.deepseek.com/auth?x=1",
                "http://127.0.0.1:3000",
                "/auth",
                true
            )
            .unwrap(),
            "http://127.0.0.1:3000/auth?x=1"
        );
        assert!(browser_url(
            "http://other.deepseek.com/auth",
            "http://127.0.0.1:3000",
            "/auth",
            true
        )
        .is_err());
        // Reject path mismatch, credentials, hash
        assert!(browser_url(
            "https://platform.deepseek.com/other",
            "https://platform.deepseek.com",
            "/auth",
            false
        )
        .is_err());
        assert!(browser_url(
            "https://u@platform.deepseek.com/auth",
            "https://platform.deepseek.com",
            "/auth",
            false
        )
        .is_err());
        assert!(browser_url(
            "https://platform.deepseek.com/auth#top",
            "https://platform.deepseek.com",
            "/auth",
            false
        )
        .is_err());
    }

    #[test]
    fn platform_headers_rejects_reserved_duplicates_and_bad_shapes() {
        let ok = platform_headers(&[
            ("X-Custom-Deploy".into(), "  staging  ".into()),
            ("X-Region".into(), "cn".into()),
        ])
        .unwrap();
        assert_eq!(ok.get("x-custom-deploy").map(String::as_str), Some("staging"));

        for reserved in RESERVED_PLATFORM_HEADERS {
            assert!(platform_headers(&[(reserved.to_uppercase(), "v".into())]).is_err());
        }
        assert!(platform_headers(&[
            ("X-Foo".into(), "1".into()),
            ("x-foo".into(), "2".into()),
        ])
        .is_err());
        assert!(platform_headers(&[("Bad Name".into(), "1".into())]).is_err());
        assert!(platform_headers(&[("X-Ok".into(), "line1\r\nline2".into())]).is_err());
    }

    #[test]
    fn platform_answer_envelope_and_initialization_exchange_never_store_token() {
        // 401 with token -> unauthorized (Expired)
        let unauth = decide_platform_answer(401, true, b"", false).unwrap_err();
        assert_eq!(unauth.code, SignInErrorCode::Expired);
        assert!(unauth.unauthorized);
        // 401 without token -> Network
        let net = decide_platform_answer(401, false, b"", false).unwrap_err();
        assert_eq!(net.code, SignInErrorCode::Network);
        assert!(!net.unauthorized);

        // Body > 65536 rejected
        let huge = vec![b' '; PLATFORM_ANSWER_MAX_BODY_BYTES + 1];
        assert_eq!(
            decide_platform_answer(200, true, &huge, false)
                .unwrap_err()
                .code,
            SignInErrorCode::Protocol
        );

        // code 40003 with token -> unauthorized
        let c40003 = decide_platform_answer(200, true, br#"{"code":40003}"#, false).unwrap_err();
        assert!(c40003.unauthorized);
        assert_eq!(c40003.code, SignInErrorCode::Expired);

        // Non-zero biz_code rejected when business=false, passed through when business=true
        let body = br#"{"code":0,"data":{"biz_code":2,"biz_data":{"ok":true}}}"#;
        assert_eq!(
            decide_platform_answer(200, true, body, false)
                .unwrap_err()
                .code,
            SignInErrorCode::Protocol
        );
        let ans = decide_platform_answer(200, true, body, true).unwrap();
        assert_eq!(ans.biz_code, 2);
        assert!(ans.biz_data.is_some());

        // initialization
        let init_val = parse_json_with_limits(
            r#"{"authorize_url":"https://platform.deepseek.com/auth","authorize_id":"aid-1","expires_in":300}"#,
            JsonLimits::default(),
        )
        .unwrap();
        let init = validate_initialization(&init_val).unwrap();
        assert_eq!(init.expires_in, 300.0);
        assert!(!format!("{init:?}").contains("aid-1"));

        // exchange: token shape checked, never stored or echoed
        let ex_val = parse_json_with_limits(
            r#"{"token":"sk-top-secret-token-value","authorized_url":"https://platform.deepseek.com/done"}"#,
            JsonLimits::default(),
        )
        .unwrap();
        let ex = validate_exchange(&ex_val).unwrap();
        assert_eq!(ex.token_len, "sk-top-secret-token-value".len());
        let ex_dbg = format!("{ex:?}");
        assert!(!ex_dbg.contains("sk-top-secret"));
        assert!(!ex_dbg.contains("platform.deepseek.com"));

        // Space or non-ASCII in token rejected
        assert!(!is_valid_exchange_token_shape("has space"));
        assert!(!is_valid_exchange_token_shape("非ASCII"));
        assert!(!is_valid_exchange_token_shape(""));
    }

    #[test]
    fn details_profile_fallback_and_wallet_decimal_grammar() {
        let user_json = parse_json_with_limits(
            r#"{"id":"u1","email":"a@b.com","mobile":"","mobile_number":"138****0000","id_profile":{"name":"","picture":""}}"#,
            JsonLimits::default(),
        )
        .unwrap();
        let prof = project_profile(&user_json).unwrap();
        assert_eq!(prof.id.as_ref().map(AccountUserId::as_str), Some("u1"));
        assert_eq!(prof.name, None);
        assert_eq!(prof.avatar_url, None);
        assert_eq!(prof.contact.as_deref(), Some("138****0000"));
        let dbg = format!("{prof:?}");
        assert!(!dbg.contains("138****0000"));
        assert!(!dbg.contains("u1"));

        // Empty email and no mobile -> contact None
        let empty_contact = parse_json_with_limits(r#"{"email":""}"#, JsonLimits::default()).unwrap();
        assert_eq!(project_profile(&empty_contact).unwrap().contact, None);

        // Wallet decimal grammar
        for valid in ["0", "-1.5", ".5", "5.", "0E-16", "1e+3", "123.456e-2"] {
            assert!(is_valid_wallet_decimal(valid), "should accept {valid}");
        }
        for invalid in ["", ".", "-.", "+1", "1e", "1e+", "NaN", "1 2", "1.2.3"] {
            assert!(!is_valid_wallet_decimal(invalid), "should reject {invalid}");
        }

        let summary_json = parse_json_with_limits(
            r#"{"normal_wallets":[{"currency":"CNY","balance":"12.50"}],"bonus_wallets":[{"currency":"USD","balance":"0E-16"}]}"#,
            JsonLimits::default(),
        )
        .unwrap();
        let summary = project_wallet_summary(&summary_json).unwrap();
        assert_eq!(summary.normal_wallets.len(), 1);
        assert_eq!(summary.bonus_wallets[0].currency, AccountCurrency::Usd);
    }

    #[test]
    fn notifications_projection_skips_malformed_and_verifies_content_id_and_ack() {
        let list_json = parse_json_with_limits(
            r#"{
              "next_poll_after": 60,
              "notifications": [
                {
                  "id": "n1",
                  "created_at": "2026-12-01T10:00:00+08:00",
                  "display_until": null,
                  "title": "Hello",
                  "body": "Secret notice body",
                  "actions": [
                    {"label": "Open", "style": "primary", "target": {"type": "app_route", "name": "account"}},
                    {"label": "Later", "style": "secondary", "target": {"type": "dismiss"}}
                  ]
                },
                {"id": "bad", "created_at": "not-a-date", "display_until": null, "title": "x", "body": "y", "actions": []}
              ]
            }"#,
            JsonLimits::default(),
        )
        .unwrap();
        let batch = project_notification_batch(&list_json).unwrap();
        assert_eq!(batch.notifications.len(), 1);
        assert_eq!(batch.skipped_count, 1);
        assert!(!format!("{:?}", batch.notifications[0]).contains("Secret notice body"));

        // Over max next_poll_after rejected
        let bad_poll = parse_json_with_limits(
            r#"{"next_poll_after": 2147484, "notifications": []}"#,
            JsonLimits::default(),
        )
        .unwrap();
        assert!(project_notification_batch(&bad_poll).is_err());

        // Content ID match / mismatch
        let single = &list_json.as_object().unwrap()["notifications"].as_array().unwrap()[0];
        let id_ok = AccountNotificationId::new("n1").unwrap();
        let id_other = AccountNotificationId::new("n2").unwrap();
        assert!(project_notification_content(single, &id_ok).is_ok());
        assert!(project_notification_content(single, &id_other).is_err());

        // Event ack
        let ack = parse_json_with_limits(r#"{"acked":true}"#, JsonLimits::default()).unwrap();
        assert!(validate_notification_event_ack(&ack).unwrap());
        let bad_ack = parse_json_with_limits(r#"{"acked":"yes"}"#, JsonLimits::default()).unwrap();
        assert!(validate_notification_event_ack(&bad_ack).is_err());
    }

    #[test]
    fn chat_history_outcomes_statuses_checked_ms_and_fetchable_url() {
        assert_eq!(
            map_export_request_outcome(0).unwrap(),
            ChatHistoryExportRequestOutcome::Created
        );
        assert_eq!(
            map_export_request_outcome(1).unwrap(),
            ChatHistoryExportRequestOutcome::NoChatUser
        );
        assert_eq!(
            map_export_request_outcome(2).unwrap(),
            ChatHistoryExportRequestOutcome::Exists
        );
        assert!(map_export_request_outcome(9).is_err());

        assert_eq!(
            project_chat_history_download(1, None, false).unwrap(),
            ChatHistoryExport::NoChatUser
        );
        assert_eq!(
            project_chat_history_download(2, None, false).unwrap(),
            ChatHistoryExport::None
        );
        assert_eq!(
            project_chat_history_download(3, None, false).unwrap(),
            ChatHistoryExport::Expired
        );

        let pending = parse_json_with_limits(r#"{"status":"PENDING"}"#, JsonLimits::default()).unwrap();
        assert_eq!(
            project_chat_history_download(0, Some(&pending), false).unwrap(),
            ChatHistoryExport::Running
        );

        let finished = parse_json_with_limits(
            r#"{"status":"FINISHED","history_download_url":"https://cdn.deepseek.com/e.zip?sig=secret","exported_at":1700000000}"#,
            JsonLimits::default(),
        )
        .unwrap();
        let res = project_chat_history_download(0, Some(&finished), false).unwrap();
        assert!(!format!("{res:?}").contains("sig=secret"));
        match res {
            ChatHistoryExport::Finished { exported_at, .. } => {
                assert_eq!(exported_at, 1_700_000_000_000);
            }
            _ => panic!("expected Finished"),
        }

        // Overflowing exported_at rejected safely
        let overflow_secs = parse_json_with_limits(
            r#"{"status":"FINISHED","history_download_url":"https://cdn.deepseek.com/e.zip","exported_at":9007199254740991}"#,
            JsonLimits::default(),
        )
        .unwrap();
        assert!(project_chat_history_download(0, Some(&overflow_secs), false).is_err());

        assert!(is_fetchable_download_url("http://127.0.0.1:9000/a.zip", true));
        assert!(!is_fetchable_download_url("http://127.0.0.1:9000/a.zip", false));
        assert!(!is_fetchable_download_url("https://u:p@cdn.deepseek.com/a.zip", true));
    }

    #[test]
    fn client_headers_locale_cookie_merge_and_logout_retry() {
        assert!(desktop_client_headers(None).is_empty());
        assert_eq!(
            desktop_client_headers(Some(DesktopPlatform::Darwin))
                .get("x-client-platform")
                .map(String::as_str),
            Some("desktop-mac")
        );
        assert_eq!(
            client_identity_headers(None, "0.4.0").unwrap()["x-client-platform"],
            "web"
        );
        assert_eq!(platform_wire_locale("zh-TW"), PlatformWireLocale::ZhCn);
        assert_eq!(platform_wire_locale("ZH_cn"), PlatformWireLocale::ZhCn);
        assert_eq!(platform_wire_locale("en-GB"), PlatformWireLocale::EnUs);
        assert_eq!(platform_wire_locale("ja"), PlatformWireLocale::EnUs);

        let headers = platform_client_headers(
            Some(DesktopPlatform::Linux),
            &AccountClientMetadata {
                version: "1.2.3".into(),
                locale: "zh-CN".into(),
                timezone_offset_seconds: 28800,
            },
        )
        .unwrap();
        assert_eq!(headers.len(), 5);
        assert_eq!(headers["x-client-bundle-id"], "");
        assert_eq!(headers["x-client-platform"], "desktop-linux");
        assert_eq!(headers["x-client-version"], "1.2.3");
        assert_eq!(headers["x-client-locale"], "zh_CN");
        assert_eq!(headers["x-client-timezone-offset"], "28800");

        let merged = merge_platform_cookies("=noval; a=1; broken; b=2", "a=9; c=3").unwrap();
        assert_eq!(merged, "a=9; b=2; c=3");

        let policy = LogoutRetryPolicy {
            max_retries: 3,
            delay_ms: 250,
            request_timeout_ms: 5000,
        };
        assert_eq!(logout_retry_delay_ms(&policy, 0).unwrap(), Some(0));
        assert_eq!(logout_retry_delay_ms(&policy, 1).unwrap(), Some(250));
        assert_eq!(logout_retry_delay_ms(&policy, 2).unwrap(), Some(500));
        assert_eq!(logout_retry_delay_ms(&policy, 3).unwrap(), Some(1000));
        assert_eq!(logout_retry_delay_ms(&policy, 4).unwrap(), None);

        // Overflow caught cleanly
        let overflow_policy = LogoutRetryPolicy {
            max_retries: 10,
            delay_ms: u64::MAX,
            request_timeout_ms: 1000,
        };
        assert!(logout_retry_delay_ms(&overflow_policy, 2).is_err());
    }

    #[test]
    fn auth_ordering_accepts_destination_binding_unconnected_and_unusable_key() {
        assert_eq!(
            auth_kind_order(DeepSeekAuthBilling::Account, None),
            vec![DeepSeekAuthKind::Account]
        );
        assert_eq!(
            auth_kind_order(DeepSeekAuthBilling::Auto, Some(DeepSeekAuthKind::Account)),
            vec![DeepSeekAuthKind::Account, DeepSeekAuthKind::ApiKey]
        );
        assert_eq!(
            auth_kind_order(DeepSeekAuthBilling::Auto, Some(DeepSeekAuthKind::ApiKey)),
            vec![DeepSeekAuthKind::ApiKey]
        );
        assert_eq!(
            auth_kind_order(DeepSeekAuthBilling::Auto, None),
            vec![DeepSeekAuthKind::ApiKey, DeepSeekAuthKind::Account]
        );

        let plans = plan_auth_candidates(
            DeepSeekAuthBilling::Auto,
            None,
            &[DeepSeekAuthKind::Account],
            &DeepSeekAuthDestination::Path("/v1/chat".into()),
            "model-plugin",
            None,
            None,
            Some("https://staging.deepseek.com/prefix"),
        );
        assert_eq!(plans.len(), 1);
        match &plans[0] {
            DeepSeekAuthCandidatePlan::Bound { kind, endpoint, .. } => {
                assert_eq!(*kind, DeepSeekAuthKind::Account);
                assert_eq!(endpoint, "https://staging.deepseek.com/v1/chat");
            }
            _ => panic!("expected Bound"),
        }

        // Absolute URL with different origin or credentials is not served (filtered out)
        let mismatch = plan_auth_candidates(
            DeepSeekAuthBilling::ApiKey,
            None,
            &[DeepSeekAuthKind::ApiKey],
            &DeepSeekAuthDestination::Url("https://other.example.com/v1".into()),
            "plugin",
            None,
            None,
            None,
        );
        assert!(mismatch.is_empty());

        let with_creds = plan_auth_candidates(
            DeepSeekAuthBilling::ApiKey,
            None,
            &[DeepSeekAuthKind::ApiKey],
            &DeepSeekAuthDestination::Url("https://user@api.deepseek.com/v1".into()),
            "plugin",
            None,
            None,
            None,
        );
        assert!(with_creds.is_empty());

        // Bad DEEPSEEK_BASE_URL produces Unresolved Deployment
        let bad_env = plan_auth_candidates(
            DeepSeekAuthBilling::Account,
            None,
            &[DeepSeekAuthKind::Account],
            &DeepSeekAuthDestination::Path("/v1".into()),
            "plugin",
            None,
            None,
            Some("https://u:p@staging.deepseek.com"),
        );
        assert!(matches!(
            bad_env[0],
            DeepSeekAuthCandidatePlan::Unresolved {
                unresolved: DeepSeekAuthUnresolvedKind::Deployment,
                ..
            }
        ));

        let msg_empty =
            format_unusable_key_message(ApiKeyRejection::Empty, "dsh", "DEEPSEEK_API_KEY");
        assert!(msg_empty.contains("is blank"));
        assert!(msg_empty.contains("DEEPSEEK_API_KEY"));
        let msg_bad = format_unusable_key_message(
            ApiKeyRejection::IllegalCharacters,
            "dsh",
            "DEEPSEEK_API_KEY",
        );
        assert!(msg_bad.contains("no HTTP header can carry"));
    }

    #[test]
    fn chat_import_parse_export_time_and_format_validators() {
        assert_eq!(parse_export_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_export_time("1970-01-01T00:00:00.123Z"), Some(123));
        assert_eq!(parse_export_time("1970-01-01T00:00:00.123456Z"), Some(123));
        assert_eq!(
            parse_export_time("1970-01-01T08:00:00.000000000+08:00"),
            Some(0)
        );
        assert_eq!(parse_export_time("2000-02-29T00:00:00Z"), Some(951_782_400_000));
        // Pre-epoch, invalid leap day, missing tz rejected
        assert_eq!(parse_export_time("1969-12-31T23:59:59Z"), None);
        assert_eq!(parse_export_time("2025-02-29T00:00:00Z"), None);
        assert_eq!(parse_export_time("2026-01-01T00:00:00"), None);
        assert_eq!(parse_export_time("not-a-timestamp"), None);

        let manifest =
            parse_json_with_limits(r#"{"export_format_version":3}"#, JsonLimits::default())
                .unwrap();
        assert_eq!(
            parse_export_manifest(&manifest).unwrap().export_format_version,
            3.0
        );

        let index = parse_json_with_limits(
            r#"[{"id":"c1","inserted_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00.500Z"}]"#,
            JsonLimits::default(),
        )
        .unwrap();
        let rows = parse_export_session_index(&index).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!format!("{:?}", rows[0]).contains("c1"));

        let session = parse_json_with_limits(
            r#"{
              "id": "c1",
              "title": "Chat",
              "current_message_id": 2,
              "inserted_at": "2026-01-01T00:00:00Z",
              "messages": [
                {
                  "id": 1,
                  "parent_id": null,
                  "role": "USER",
                  "status": "FINISHED",
                  "inserted_at": "2026-01-01T00:00:00Z",
                  "fragments": [
                    {"type": "REQUEST", "content": "hi"},
                    {"type": "FUTURE_UNKNOWN_FRAGMENT", "extra": 123}
                  ]
                }
              ]
            }"#,
            JsonLimits::default(),
        )
        .unwrap();
        let parsed = parse_export_session_file(&session).unwrap();
        assert_eq!(
            validate_known_fragment(&parsed.messages[0].fragments[0]).unwrap(),
            Some(KnownFragmentType::Request)
        );
        assert_eq!(
            validate_known_fragment(&parsed.messages[0].fragments[1]).unwrap(),
            None
        );

        // Missing required field on known fragment fails
        let bad_frag =
            parse_json_with_limits(r#"{"type":"REQUEST"}"#, JsonLimits::default()).unwrap();
        assert!(validate_known_fragment(&bad_frag).is_err());
    }

    #[test]
    fn known_fragments_validate_all_twelve_variants() {
        let samples = [
            (r#"{"type":"REQUEST","content":"hi"}"#, KnownFragmentType::Request),
            (r#"{"type":"RESPONSE","content":"ok"}"#, KnownFragmentType::Response),
            (r#"{"type":"THINK","content":"...","elapsed_secs":1.5}"#, KnownFragmentType::Think),
            (r#"{"type":"TEMPLATE_RESPONSE","content":"t"}"#, KnownFragmentType::TemplateResponse),
            (
                r#"{"type":"TOOL_SEARCH","queries":["q"],"results":[{"url":"https://a.test","title":null}],"stage_id":1}"#,
                KnownFragmentType::ToolSearch,
            ),
            (
                r#"{"type":"TOOL_OPEN","status":"FINISHED","url":null}"#,
                KnownFragmentType::ToolOpen,
            ),
            (
                r#"{"type":"TOOL_FIND","status":"FINISHED","pattern":"foo"}"#,
                KnownFragmentType::ToolFind,
            ),
            (
                r#"{"type":"READ_LINK","results":[{"url":"https://a.test","title":"A"}]}"#,
                KnownFragmentType::ReadLink,
            ),
            (
                r#"{"type":"TOOL_IMAGE_SEARCH","status":"FINISHED","results":[1,"x"]}"#,
                KnownFragmentType::ToolImageSearch,
            ),
            (
                r#"{"type":"PARTIAL_FILE_READ","ratio":0.5}"#,
                KnownFragmentType::PartialFileRead,
            ),
            (r#"{"type":"TIP","content":"hint"}"#, KnownFragmentType::Tip),
            (
                r#"{"type":"FILE","files":[{"id":"f1","file_name":"a.txt","is_image":false,"export_path":null}]}"#,
                KnownFragmentType::File,
            ),
        ];
        for (raw, expected) in samples {
            let val = parse_json_with_limits(raw, JsonLimits::default()).unwrap();
            assert_eq!(validate_known_fragment(&val).unwrap(), Some(expected));
        }
    }

    #[test]
    fn boundary_oversized_non_ascii_and_redacted_debug_never_panic() {
        let huge_url = format!("https://example.com/{}", "a".repeat(MAX_URL_BYTES));
        assert!(platform_origin(&huge_url, false, PlatformOriginField::PlatformOrigin).is_err());
        assert!(browser_url(&huge_url, "https://example.com", "/", false).is_err());
        assert!(login_origin(&huge_url).is_err());
        assert!(!is_fetchable_download_url(&huge_url, true));

        let huge_token = "a".repeat(MAX_TOKEN_BYTES + 1);
        assert!(!is_valid_exchange_token_shape(&huge_token));

        let huge_cookies = "a=1; ".repeat(MAX_COOKIE_HEADER_BYTES);
        assert!(merge_platform_cookies(&huge_cookies, "").is_err());

        let too_many_headers: Vec<(String, String)> = (0..=MAX_PLATFORM_HEADERS)
            .map(|i| (format!("X-H-{i}"), "v".into()))
            .collect();
        assert!(platform_headers(&too_many_headers).is_err());

        // Non-ASCII inputs handled safely without panic
        assert!(platform_origin("https://例え.jp", false, PlatformOriginField::PlatformOrigin).is_err());
        assert!(!is_valid_wallet_decimal("１２３"));
        assert_eq!(parse_export_time("２０２６-01-01T00:00:00Z"), None);
        assert!(!is_valid_iso_datetime_with_offset("中文时间"));
        assert_eq!(platform_wire_locale("中文"), PlatformWireLocale::EnUs);

        // Logout retry policy exceeding MAX_LOGOUT_RETRIES fails closed
        let huge_policy = LogoutRetryPolicy {
            max_retries: MAX_LOGOUT_RETRIES + 1,
            delay_ms: 100,
            request_timeout_ms: 1000,
        };
        assert!(logout_retry_delay_ms(&huge_policy, 1).is_err());

        // Auth connection & destination Debug redaction
        let conn = DeepSeekAuthConnection {
            base_url: "https://internal-secret-host.deepseek.com".into(),
            reference: Some("DEEPSEEK_API_KEY".into()),
            owner: Some("owner".into()),
        };
        assert!(!format!("{conn:?}").contains("internal-secret-host"));
        let dest = DeepSeekAuthDestination::Url("https://internal-secret-host.deepseek.com/v1".into());
        assert!(!format!("{dest:?}").contains("internal-secret-host"));
    }

    #[test]
    fn platform_auth_error_converts_to_harness_error_without_leaks() {
        let err = PlatformAuthError::unauthorized("loc", "re-login");
        let dbg = format!("{err:?}");
        assert!(dbg.contains("Expired"));
        assert!(dbg.contains("unauthorized: true"));
        let he: HarnessError = err.into();
        assert_eq!(he.code, ErrorCode::InvalidState);

        let proto = PlatformAuthError::new(SignInErrorCode::Protocol, "loc", "fix");
        assert_eq!(proto.into_harness_error().code, ErrorCode::InvalidInput);

        let net = PlatformAuthError::new(SignInErrorCode::Network, "loc", "retry");
        assert_eq!(net.into_harness_error().code, ErrorCode::IoError);
    }
}
