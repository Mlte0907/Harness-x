//! Branded credential identifiers: [`CredentialRef`] and [`CredentialKey`].
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials/src/types.ts:14-31`
//! - `upstream/dsh/packages/credentials/credentials/src/index.ts:21-118`

use std::fmt;
use std::str::FromStr;

use crate::{CredentialsError, CredentialsErrorCode};

/// Bar v2 byte cap on a [`CredentialRef`] identifier.
pub const MAX_CREDENTIAL_REF_BYTES: usize = 512;

/// Bar v2 byte cap on a single [`CredentialKey`] segment (`scope` or `id`).
pub const MAX_CREDENTIAL_KEY_SEGMENT_BYTES: usize = 256;

/// Bar v2 byte cap on a joined `<scope>/<id>` [`CredentialKey`] (`256 + 1 + 256`).
pub const MAX_CREDENTIAL_KEY_BYTES: usize = MAX_CREDENTIAL_KEY_SEGMENT_BYTES * 2 + 1;

/// Whether `value` matches `REF_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/` within
/// [`MAX_CREDENTIAL_REF_BYTES`] (`credentials/src/index.ts:21,46-48`).
pub fn is_credential_ref_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_REF_BYTES {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether `value` matches `KEY_SEGMENT_PATTERN = /^[a-z][a-z0-9-]*$/` within
/// [`MAX_CREDENTIAL_KEY_SEGMENT_BYTES`] (`credentials/src/index.ts:24,59-61`).
pub fn is_credential_key_segment(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL_KEY_SEGMENT_BYTES {
        return false;
    }
    let first = bytes[0];
    if !first.is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Nominal reference to one credential: a POSIX-style environment-variable name
/// (`credentials/src/types.ts:14`, `credentials/src/index.ts:31-36`).
///
/// Only admitted reference names can construct this type, so `Debug` and
/// `Display` expose the admitted name safely.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialRef(String);

impl CredentialRef {
    /// Validate and brand a raw string as a [`CredentialRef`]
    /// (`credentials/src/index.ts:31-36`).
    ///
    /// Rejection diagnostics never echo the candidate string (only byte length).
    pub fn parse(value: &str) -> Result<Self, CredentialsError> {
        if value.len() > MAX_CREDENTIAL_REF_BYTES {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InputTooLarge,
                format!("credential ref length <= {MAX_CREDENTIAL_REF_BYTES} bytes"),
                format!("candidate_len={}", value.len()),
                "harness-credentials::CredentialRef::parse (credentials/src/index.ts:31-36)",
            ));
        }
        if !is_credential_ref_name(value) {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InvalidCredentialRef,
                "POSIX identifier matching ^[A-Za-z_][A-Za-z0-9_]*$",
                format!("candidate_len={}", value.len()),
                "harness-credentials::CredentialRef::parse (credentials/src/index.ts:31-36)",
            ));
        }
        Ok(Self(value.to_string()))
    }

    /// Borrow the validated reference name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the owned reference name.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Debug for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CredentialRef").field(&self.0).finish()
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CredentialRef {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Brand a raw string as a [`CredentialRef`] (`credentials/src/index.ts:31-36`).
pub fn credential_ref(value: &str) -> Result<CredentialRef, CredentialsError> {
    CredentialRef::parse(value)
}

/// Nominal address of one stored credential record: `<scope>/<id>`, disjoint
/// from [`CredentialRef`] because `/` is mandatory here and forbidden there
/// (`credentials/src/types.ts:16-31`, `credentials/src/index.ts:71-118`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialKey {
    joined: String,
    slash_index: usize,
}

impl CredentialKey {
    /// Brand a `(scope, id)` pair as a [`CredentialKey`]
    /// (`credentials/src/index.ts:71-78`).
    ///
    /// Rejection diagnostics never echo the candidate segment text.
    pub fn new(scope: &str, id: &str) -> Result<Self, CredentialsError> {
        for (which, segment) in [("scope", scope), ("id", id)] {
            if segment.len() > MAX_CREDENTIAL_KEY_SEGMENT_BYTES {
                return Err(CredentialsError::new(
                    CredentialsErrorCode::InputTooLarge,
                    format!(
                        "credential key {which} length <= {MAX_CREDENTIAL_KEY_SEGMENT_BYTES} bytes"
                    ),
                    format!("{which}_len={}", segment.len()),
                    "harness-credentials::CredentialKey::new (credentials/src/index.ts:71-78)",
                ));
            }
            if !is_credential_key_segment(segment) {
                return Err(CredentialsError::new(
                    CredentialsErrorCode::InvalidCredentialKeySegment,
                    format!("credential key {which} matching ^[a-z][a-z0-9-]*$"),
                    format!("{which}_len={}", segment.len()),
                    "harness-credentials::CredentialKey::new (credentials/src/index.ts:71-78)",
                ));
            }
        }
        let slash_index = scope.len();
        let total = slash_index
            .checked_add(1)
            .and_then(|n| n.checked_add(id.len()))
            .ok_or_else(|| {
                CredentialsError::new(
                    CredentialsErrorCode::InputTooLarge,
                    "non-overflowing credential key byte length",
                    format!("scope_len={}, id_len={}", scope.len(), id.len()),
                    "harness-credentials::CredentialKey::new (credentials/src/index.ts:71-78)",
                )
            })?;
        let mut joined = String::with_capacity(total);
        joined.push_str(scope);
        joined.push('/');
        joined.push_str(id);
        Ok(Self {
            joined,
            slash_index,
        })
    }

    /// Brand a stored `<scope>/<id>` string as a [`CredentialKey`]
    /// (`credentials/src/index.ts:87-94`).
    ///
    /// Requires exactly two segments separated by `/`. Rejection diagnostics
    /// never echo the candidate text.
    pub fn parse(value: &str) -> Result<Self, CredentialsError> {
        if value.len() > MAX_CREDENTIAL_KEY_BYTES {
            return Err(CredentialsError::new(
                CredentialsErrorCode::InputTooLarge,
                format!("credential key length <= {MAX_CREDENTIAL_KEY_BYTES} bytes"),
                format!("candidate_len={}", value.len()),
                "harness-credentials::CredentialKey::parse (credentials/src/index.ts:87-94)",
            ));
        }
        let mut parts = value.split('/');
        let first = parts.next();
        let second = parts.next();
        let third = parts.next();
        match (first, second, third) {
            (Some(scope), Some(id), None) => Self::new(scope, id),
            _ => Err(CredentialsError::new(
                CredentialsErrorCode::InvalidCredentialKey,
                "exactly two slash-separated segments <scope>/<id>",
                format!("candidate_len={}", value.len()),
                "harness-credentials::CredentialKey::parse (credentials/src/index.ts:87-94)",
            )),
        }
    }

    /// Borrow the joined `<scope>/<id>` key string.
    pub fn as_str(&self) -> &str {
        &self.joined
    }

    /// Borrow the owning plugin scope segment (`credentials/src/index.ts:103-107`).
    pub fn scope(&self) -> &str {
        &self.joined[..self.slash_index]
    }

    /// Borrow the owning plugin's addressing id segment (`credentials/src/index.ts:116-118`).
    pub fn id(&self) -> &str {
        &self.joined[self.slash_index + 1..]
    }

    /// Consume the wrapper and return the owned `<scope>/<id>` string.
    pub fn into_inner(self) -> String {
        self.joined
    }
}

impl fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CredentialKey").field(&self.joined).finish()
    }
}

impl fmt::Display for CredentialKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.joined)
    }
}

impl FromStr for CredentialKey {
    type Err = CredentialsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Brand a `(scope, id)` pair as a [`CredentialKey`] (`credentials/src/index.ts:71-78`).
pub fn credential_key(scope: &str, id: &str) -> Result<CredentialKey, CredentialsError> {
    CredentialKey::new(scope, id)
}

/// Parse a `<scope>/<id>` string into a [`CredentialKey`] (`credentials/src/index.ts:87-94`).
pub fn parse_credential_key(value: &str) -> Result<CredentialKey, CredentialsError> {
    CredentialKey::parse(value)
}

/// Read the scope segment of a [`CredentialKey`] (`credentials/src/index.ts:103-107`).
pub fn credential_key_scope(key: &CredentialKey) -> &str {
    key.scope()
}

/// Read the id segment of a [`CredentialKey`] (`credentials/src/index.ts:116-118`).
pub fn credential_key_id(key: &CredentialKey) -> &str {
    key.id()
}
