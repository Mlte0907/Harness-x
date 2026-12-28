//! `harness-settings` — Layered settings (`default < user < workspace`), schema validation,
//! structural secret redaction, and fail-closed environment-variable credential references.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/redact.ts:16-116` (`SchemaNode`,
//!     `RedactedSecret`, `RedactedValue`, `redactSecrets` structural `role('secret')` stripping
//!     with object/dict/array/union/intersect traversal and sidecar position deduplication)
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:46-184` (`SettingsConflictError`,
//!     `SettingsPathOp`, `applyPathOp`, `cloneJsonShaped` finite-number & JSON-shape validation,
//!     `mergeLayers` recursive plain-object merge with wholesale array/scalar replacement)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:6-60` (`SettingsNamespace`,
//!     `SettingsSecretView`, `SettingsPathOpView`)
//!   - `upstream/dsh/packages/credentials/credentials/src/api-key.ts:15-41` (`LEGAL_API_KEY`
//!     `/^[\\x21-\\x7E]+$/`, `ApiKeyRejection`, `normalizeApiKey`)
//!   - `upstream/dsh/packages/credentials/credentials/src/types.ts:12-75` (`CredentialRef`,
//!     `CredentialKey`, `CredentialInfo`)
//!   - `upstream/dsh/packages/credentials/credentials/src/index.ts:21-125` (`REF_PATTERN`,
//!     `KEY_SEGMENT_PATTERN`, `credentialRef`, `isCredentialRefName`, `credentialKey`,
//!     `parseCredentialKey`, `credentialKeyScope`, `credentialKeyId`, `ResolvedCredential`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient I/O: all filesystem & env reads go
//!     through injected `FsCap` / `EnvLookup`, enforcing Invariant #3)
//!   - `upstream/blood-guide/packages.txt:103` & `AGENTS.md` §5, §6 (secrets never enter logs,
//!     errors, or `Debug`/`Display` output; structured five-field `HarnessError`)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` `SettingValue` JSON-shaped tree + lossless JSON codec avoids external serde
//!     dependencies in `harness-settings` while enforcing finite numbers and schema validation.
//!   - `SecretValue` newtype redacts both `Debug` and `Display` to `"[REDACTED]"` so resolved
//!     credentials can never leak accidentally; callers only store `CredentialRef` (env var name).
//!   - `LayeredSettings` merges explicit `default < user < workspace` layers with optimistic
//!     revision checks (`SETTINGS_CONFLICT`) and `FsCap`-backed persistence.

#![forbid(unsafe_code)]

pub mod credentials;
pub mod layers;
pub mod redact;
pub mod schema;
pub mod value;

pub use credentials::{
    is_credential_key_segment, is_credential_ref_name, normalize_api_key, ApiKeyRejection,
    CredentialInfo, CredentialKey, CredentialRef, CredentialResolver, EnvFileLookup, EnvLookup,
    MemoryEnvLookup, ResolvedSecret, SecretValue,
};
pub use layers::{
    merge_layers, LayeredSettings, SettingsLayer, SettingsPathOp, ERR_SETTINGS_CONFLICT,
};
pub use redact::{redact_secrets, RedactedSecret, RedactedValue};
pub use schema::{validate_setting, SettingSchema};
pub use value::SettingValue;
