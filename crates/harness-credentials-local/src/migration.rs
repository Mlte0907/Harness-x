//! Pre-release flat-layout recognition and version-1 migration rendering.
//!
//! # Provenance
//! - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:268-301`
//!   (`renderFlatLayoutMigration`)
//! - `upstream/dsh/packages/credentials/credentials-local/tests/migration.spec.ts:44-140`

use std::fmt;

use harness_credentials::{is_credential_ref_name, MAX_CREDENTIAL_VALUE_BYTES};
use harness_types::JsonValue;

use crate::document::{MAX_DOCUMENT_BYTES, MAX_REFS_ENTRIES};
use crate::spec::DOCUMENT_VERSION;
use crate::{LocalCredentialsError, LocalCredentialsErrorCode};

/// Rendered version-1 document text produced by [`render_flat_layout_migration`].
///
/// `Debug` redacts the document contents to byte length only so secret values
/// never enter logs or panic diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct MigratedDocument(String);

impl MigratedDocument {
    /// Borrow the rendered YAML document text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume the wrapper and return the rendered text.
    pub fn into_inner(self) -> String {
        self.0
    }

    /// Byte length of the rendered document.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the rendered document is empty (always `false` for valid migrations).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for MigratedDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigratedDocument")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Pure flat-layout migration recognizer and renderer mirroring
/// `renderFlatLayoutMigration(text)` (`index.ts:280-301`):
///
/// Because this crate is pure `std` without a YAML parser dependency, the
/// caller supplies both the original `raw_text` and the parsed top-level
/// `parsed_root` (`JsonValue`).
///
/// Recognizes ONLY:
/// - `raw_text` within [`MAX_DOCUMENT_BYTES`]
/// - `parsed_root` is a non-empty `JsonValue::Object` within [`MAX_REFS_ENTRIES`]
/// - No line in `raw_text` starts with `%`, `---`, or `...` (YAML directive/marker)
/// - No key equals `"version"`
/// - Every key satisfies [`is_credential_ref_name`]
/// - Every value is a non-empty `JsonValue::String` within [`MAX_CREDENTIAL_VALUE_BYTES`]
///
/// When recognized, nests the original lines verbatim under `version: 1\nrefs:\n`
/// with two leading spaces on non-empty lines and ensures a trailing `\n`.
/// Returns `Ok(None)` for any document that does not match the flat layout.
pub fn render_flat_layout_migration(
    raw_text: &str,
    parsed_root: &JsonValue,
) -> Result<Option<MigratedDocument>, LocalCredentialsError> {
    if raw_text.len() > MAX_DOCUMENT_BYTES {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("flat document length <= {MAX_DOCUMENT_BYTES} bytes"),
            format!("document_len={}", raw_text.len()),
            "harness-credentials-local::render_flat_layout_migration (index.ts:280-301)",
        ));
    }

    let JsonValue::Object(entries) = parsed_root else {
        return Ok(None);
    };
    if entries.is_empty() {
        return Ok(None);
    }
    if entries.len() > MAX_REFS_ENTRIES {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::LimitExceeded,
            format!("flat document entry count <= {MAX_REFS_ENTRIES}"),
            format!("entry_count={}", entries.len()),
            "harness-credentials-local::render_flat_layout_migration (index.ts:280-301)",
        ));
    }

    // Directive or document marker lines cannot survive indentation into `refs:`
    // (`index.ts:284-288`).
    let mut non_empty_lines: usize = 0;
    for line in raw_text.split('\n') {
        if line.starts_with('%') || line.starts_with("---") || line.starts_with("...") {
            return Ok(None);
        }
        if !line.is_empty() {
            non_empty_lines = non_empty_lines.checked_add(1).ok_or_else(|| {
                LocalCredentialsError::new(
                    LocalCredentialsErrorCode::LimitExceeded,
                    "non-overflowing line count",
                    "line_count=overflow",
                    "harness-credentials-local::render_flat_layout_migration (index.ts:299)",
                )
            })?;
        }
    }

    // Every top-level entry must be an addressable CredentialRef (not "version")
    // mapped to a non-empty string scalar (`index.ts:289-298`).
    for (key, value) in entries {
        if key == "version" || !is_credential_ref_name(key) {
            return Ok(None);
        }
        let JsonValue::String(s) = value else {
            return Ok(None);
        };
        if s.is_empty() || s.len() > MAX_CREDENTIAL_VALUE_BYTES {
            return Ok(None);
        }
    }

    let header = format!("version: {DOCUMENT_VERSION}\nrefs:\n");
    let indent_bytes = non_empty_lines.checked_mul(2).ok_or_else(|| {
        LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            "non-overflowing migrated byte length",
            "indent_bytes=overflow",
            "harness-credentials-local::render_flat_layout_migration (index.ts:299-300)",
        )
    })?;
    let trailing_newline = usize::from(!raw_text.ends_with('\n'));
    let total_bytes = header
        .len()
        .checked_add(raw_text.len())
        .and_then(|n| n.checked_add(indent_bytes))
        .and_then(|n| n.checked_add(trailing_newline))
        .ok_or_else(|| {
            LocalCredentialsError::new(
                LocalCredentialsErrorCode::InputTooLarge,
                "non-overflowing migrated byte length",
                "output_len=overflow",
                "harness-credentials-local::render_flat_layout_migration (index.ts:299-300)",
            )
        })?;

    // Allow bounded expansion from indentation up to 2 * MAX_DOCUMENT_BYTES.
    let max_migrated_bytes = MAX_DOCUMENT_BYTES.checked_mul(2).unwrap_or(usize::MAX);
    if total_bytes > max_migrated_bytes {
        return Err(LocalCredentialsError::new(
            LocalCredentialsErrorCode::InputTooLarge,
            format!("migrated document length <= {max_migrated_bytes} bytes"),
            format!("output_len={total_bytes}"),
            "harness-credentials-local::render_flat_layout_migration (index.ts:299-300)",
        ));
    }

    let mut out = String::with_capacity(total_bytes);
    out.push_str(&header);
    let mut first = true;
    for line in raw_text.split('\n') {
        if !first {
            out.push('\n');
        }
        first = false;
        if !line.is_empty() {
            out.push_str("  ");
            out.push_str(line);
        }
    }
    if !raw_text.ends_with('\n') {
        out.push('\n');
    }

    Ok(Some(MigratedDocument(out)))
}
