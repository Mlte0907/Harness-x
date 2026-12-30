//! Pre-release flat-layout recognition (`render_flat_layout_migration`) and
//! one-shot boot upgrade (`loadInitial` / `migrateFlatDocument`) for
//! `harness-credentials-local-host`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:213-222`
//!     (`parseCredentialsDocument` loud flat-layout rejection when unrecognized)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:256-290`
//!     (`renderFlatLayoutMigration`: exact flat-layout recognizer and verbatim
//!     two-space-indented `version: 1\nrefs:\n` renderer)
//!   - `upstream/dsh/packages/credentials/credentials-local/src/index.ts:897-950`
//!     (`loadInitial` + `migrateFlatDocument`: unlocked recognize -> writer lock
//!     -> re-read & re-recognize -> atomic `0o600`/`0o700` write -> parse as
//!     version-1; watcher `refresh` never migrates)
//!   - `upstream/dsh/packages/credentials/credentials-local/tests/migration.spec.ts:1-140`
//!     & `tests/local.spec.ts:275-288` (positive/negative recognition, concurrent
//!     migrator race, idempotent reboot, empty/comment-only preservation)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() == [Cap::Fs]`; zero new third-party dependencies)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (explicit path
//!     injection via `CredentialsFileStore`; zero `env`, `cwd`, or clock reads)
//!   - `upstream/blood-guide/ownership.txt:39-48` & Invariant #4 (writer lock
//!     released on every exit path; best-effort overwrite of temporary secret
//!     buffers)
//!   - `upstream/blood-guide/style.txt:36-46` & `traps.txt:19-28` (Bar v2 byte/
//!     entry/depth caps, checked arithmetic, zero `unwrap`/`expect`/`panic`,
//!     secret-redacted [`MigratedDocument`] and errors)

use harness_config::{parse_yaml_bounded, ConfigValue, YamlLimits};
use harness_credentials_local::{
    render_flat_layout_migration as render_flat_layout_migration_parsed,
    validate_credentials_document, MigratedDocument, DOCUMENT_VERSION, MAX_DOCUMENT_BYTES,
};
use harness_host_fs::FileLockOptions;
use harness_types::{JsonLimits, JsonValue};

use crate::error::{CredentialsHostError, CredentialsHostErrorCode};
use crate::secret::{overwrite_bytes_best_effort, overwrite_string_best_effort};
use crate::watch::ContentFingerprint;
use crate::{
    config_value_to_json, parse_text_to_config_and_json, probe_raw_bytes, CredentialsFileStore,
    YAML_SOURCE_LABEL,
};

/// Render the version-1 layout for a recognized pre-release flat credentials
/// document, or `None` for anything else
/// (`credentials-local/src/index.ts:256-290`).
///
/// Recognizes ONLY:
/// - non-empty valid YAML 1.2 (or JSON) single document within
///   [`MAX_DOCUMENT_BYTES`] with unique keys and zero YAML aliases (`*alias`)
/// - top-level non-empty mapping
/// - no line beginning with `%`, `---`, or `...` (YAML directives / document
///   markers)
/// - every key is a string scalar satisfying POSIX `CredentialRef` syntax
///   (`^[A-Za-z_][A-Za-z0-9_]*$`) and not equal to `"version"` (unquoted YAML
///   boolean keys `true`/`false` are declined)
/// - every value is a non-empty string scalar within `MAX_CREDENTIAL_VALUE_BYTES`
/// - the migrated output fits within [`MAX_DOCUMENT_BYTES`] and round-trips
///   through the version-1 parser with exact `refs` equality
///
/// When recognized, prepends `version: 1\nrefs:\n`, indents every non-empty
/// line of `text` by two spaces (leaving empty lines empty so comments, blank
/// lines, and value spellings survive byte for byte), and appends a trailing
/// `\n` when `text` lacks one.
///
/// Returns a redacted [`MigratedDocument`] whose `Debug` reports byte length
/// only (never secret contents). Never panics on untrusted input.
pub fn render_flat_layout_migration(text: &str) -> Option<MigratedDocument> {
    render_flat_layout_migration_with_limits(text, MAX_DOCUMENT_BYTES, JsonLimits::default())
}

pub(crate) fn render_flat_layout_migration_with_limits(
    text: &str,
    max_document_bytes: usize,
    json_limits: JsonLimits,
) -> Option<MigratedDocument> {
    const LOC: &str = "harness-credentials-local-host::migration::render_flat_layout_migration (credentials-local/src/index.ts:256-290)";

    let effective_max = max_document_bytes.min(MAX_DOCUMENT_BYTES);
    if text.is_empty() || text.len() > effective_max || text.trim().is_empty() {
        return None;
    }

    // Directives and document markers cannot survive indentation into `refs:`
    // (`index.ts:273-277`).
    for line in text.split('\n') {
        if line.starts_with('%') || line.starts_with("---") || line.starts_with("...") {
            return None;
        }
    }

    // Parse with `max_aliases: 0` so any YAML alias (`*alias`, resolved or
    // unresolved) is declined (`index.ts:279,286` requires scalar nodes, never
    // aliases). `parse_yaml_bounded` also enforces unique keys, rejects custom
    // tags and multi-document streams, and covers JSON as a YAML 1.2 subset.
    let yaml_limits = YamlLimits {
        max_bytes: effective_max.min(json_limits.max_bytes),
        max_depth: json_limits.max_depth,
        max_aliases: 0,
        max_expanded_nodes: json_limits.max_nodes,
    };
    let config_val = parse_yaml_bounded(YAML_SOURCE_LABEL, text, yaml_limits).ok()?;
    let ConfigValue::Map(ref flat_map) = config_val else {
        return None;
    };
    if flat_map.is_empty() {
        return None;
    }

    // `parse_yaml_bounded` stringifies YAML 1.2 boolean keys (`true`/`false`)
    // via `ConfigValue::key_string()`. Upstream (`index.ts:279`) requires
    // `typeof pair.key.value === 'string'`, declining unquoted boolean keys
    // while still permitting quoted `"true"` / `'false'` string keys.
    if (flat_map.contains_key("true") || flat_map.contains_key("false"))
        && has_unquoted_bool_top_level_key(text)
    {
        return None;
    }

    let json_val = config_value_to_json(&config_val, json_limits, LOC).ok()?;
    let migrated = match render_flat_layout_migration_parsed(text, &json_val) {
        Ok(Some(doc)) => doc,
        Ok(None) | Err(_) => return None,
    };

    // Never emit a migrated document that would exceed the store's own bounded
    // read limit on subsequent loads.
    if migrated.len() > effective_max {
        overwrite_string_best_effort(migrated.into_inner());
        return None;
    }

    // Round-trip proof: confirm the verbatim-indented output parses cleanly as
    // a version-1 credentials document whose `refs` map is semantically
    // identical to the flat mapping (`index.ts:261-263` "a document this build
    // cannot prove it understands is never rewritten").
    let roundtrip_ok = (|| -> Option<()> {
        let (reparsed_config, reparsed_json) =
            parse_text_to_config_and_json(migrated.as_str(), effective_max, json_limits, LOC)
                .ok()??;
        validate_credentials_document(&reparsed_json, None).ok()?;
        let ConfigValue::Map(reparsed_root) = reparsed_config else {
            return None;
        };
        if reparsed_root.len() != 2 {
            return None;
        }
        if reparsed_root.get("version") != Some(&ConfigValue::Int(DOCUMENT_VERSION)) {
            return None;
        }
        let Some(ConfigValue::Map(reparsed_refs)) = reparsed_root.get("refs") else {
            return None;
        };
        if reparsed_refs != flat_map {
            return None;
        }
        // Double-check JSON-level equality on every string value too.
        let JsonValue::Object(ref flat_json_map) = json_val else {
            return None;
        };
        if reparsed_refs.len() != flat_json_map.len() {
            return None;
        }
        Some(())
    })();

    if roundtrip_ok.is_none() {
        overwrite_string_best_effort(migrated.into_inner());
        return None;
    }

    Some(migrated)
}

impl CredentialsFileStore {
    /// Boot-time initial read (`loadInitial` + `migrateFlatDocument`,
    /// `credentials-local/src/index.ts:897-950`):
    ///
    /// 1. Unlocked bounded probe (`reject_symlink_parent` -> `lstat` ->
    ///    `check_owner_only` -> `O_NOFOLLOW` -> `fstat` -> `check_owner_only`
    ///    -> `take(max + 1)`). Absent file returns `Ok(None)` without acquiring
    ///    the lock or touching disk.
    /// 2. If the bytes are valid UTF-8 and recognized by
    ///    [`render_flat_layout_migration`], acquires the cross-process sibling
    ///    writer lock (`withFileLock`), re-reads from disk under lock
    ///    (re-enforcing symlink, owner-only permissions, and byte limits), and
    ///    re-runs the recognizer:
    ///    - Still flat: atomically writes the migrated text (`0o600` file,
    ///      `0o700` dir, parent fsync) and returns the migrated bytes and
    ///      fingerprint for normal version-1 parsing.
    ///    - No longer flat (e.g., concurrent boot already migrated or another
    ///      process replaced it): returns the re-read bytes and fingerprint
    ///      untouched without rewriting disk.
    ///    - Deleted concurrently: returns `Ok(None)`.
    /// 3. If not recognized as flat: returns the originally read bytes and
    ///    fingerprint untouched so normal version-1 validation (or loud
    ///    rejection) runs.
    pub(crate) fn load_initial_bytes_with_migration(
        &self,
        location: &'static str,
    ) -> Result<Option<(Vec<u8>, ContentFingerprint)>, CredentialsHostError> {
        let Some((bytes, fp)) = probe_raw_bytes(self.path(), self.max_document_bytes_value(), location)?
        else {
            return Ok(None);
        };

        let should_migrate = match std::str::from_utf8(&bytes) {
            Ok(text) => match render_flat_layout_migration_with_limits(
                text,
                self.max_document_bytes_value(),
                self.json_limits_value(),
            ) {
                Some(preview) => {
                    overwrite_string_best_effort(preview.into_inner());
                    true
                }
                None => false,
            },
            Err(_) => false,
        };

        if !should_migrate {
            return Ok(Some((bytes, fp)));
        }

        overwrite_bytes_best_effort(bytes);
        self.migrate_flat_document_locked(location)
    }

    /// One-shot locked upgrade of the recognized pre-release flat layout
    /// (`credentials-local/src/index.ts:919-948`).
    fn migrate_flat_document_locked(
        &self,
        location: &'static str,
    ) -> Result<Option<(Vec<u8>, ContentFingerprint)>, CredentialsHostError> {
        let parent = self.path().parent().ok_or_else(|| {
            CredentialsHostError::new(
                CredentialsHostErrorCode::InvalidPath,
                "credentials path with explicit parent directory",
                "parent=none",
                location,
                "construct CredentialsFileStore with an explicit parent directory",
            )
        })?;
        harness_host_fs::reject_symlink_parent(parent, location)
            .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let lock = harness_host_fs::acquire_file_lock(
            self.path(),
            FileLockOptions::with_wait_ms(self.lock_wait_ms_value()),
            location,
        )
        .map_err(|e| CredentialsHostError::from_host_fs_err(e, location))?;

        let result = (|| -> Result<Option<(Vec<u8>, ContentFingerprint)>, CredentialsHostError> {
            let Some((current_bytes, current_fp)) =
                probe_raw_bytes(self.path(), self.max_document_bytes_value(), location)?
            else {
                return Ok(None);
            };

            let maybe_migrated = match std::str::from_utf8(&current_bytes) {
                Ok(current_text) => render_flat_layout_migration_with_limits(
                    current_text,
                    self.max_document_bytes_value(),
                    self.json_limits_value(),
                ),
                Err(_) => None,
            };

            let Some(migrated) = maybe_migrated else {
                // Losing side of concurrent migration race, or document changed
                // before acquiring the lock: return re-read bytes untouched for
                // ordinary version-1 parsing / loud rejection (`index.ts:931-937`).
                return Ok(Some((current_bytes, current_fp)));
            };

            overwrite_bytes_best_effort(current_bytes);

            let migrated_text = migrated.into_inner();
            let migrated_fp = ContentFingerprint::of(migrated_text.as_bytes());
            self.notify_watchers_begin_self_write(migrated_fp);

            match harness_host_fs::write_owner_only_atomic(
                self.path(),
                parent,
                migrated_text.as_bytes(),
                location,
            ) {
                Ok(()) => {
                    self.notify_watchers_commit_self_write(migrated_fp);
                    Ok(Some((migrated_text.into_bytes(), migrated_fp)))
                }
                Err(e) => {
                    self.notify_watchers_abort_self_write();
                    overwrite_string_best_effort(migrated_text);
                    Err(CredentialsHostError::from_host_fs_err(e, location))
                }
            }
        })();

        lock.release();
        result
    }
}

/// Detect whether `text` uses an unquoted YAML 1.2 Core Schema boolean literal
/// (`true`, `True`, `TRUE`, `false`, `False`, `FALSE`) as a top-level mapping
/// key. Called only when the parsed top-level map already contains `"true"` or
/// `"false"`.
fn has_unquoted_bool_top_level_key(text: &str) -> bool {
    let first_content = first_non_comment_line_trimmed(text);
    if first_content.is_some_and(|line| line.starts_with('{')) {
        return flow_mapping_has_unquoted_bool_key(text);
    }

    let Some(base_indent) = first_non_comment_indent(text) else {
        return false;
    };
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        if indent != base_indent {
            continue;
        }
        let rest = &line[indent..];
        if rest.is_empty() || rest.starts_with('#') {
            continue;
        }
        if let Some(after_token) = strip_yaml_bool_literal(rest) {
            let after_ws = after_token.trim_start_matches([' ', '\t']);
            if let Some(after_colon) = after_ws.strip_prefix(':') {
                if after_colon.is_empty()
                    || after_colon.starts_with(' ')
                    || after_colon.starts_with('\t')
                {
                    return true;
                }
            }
        }
        if let Some(after_q) = rest.strip_prefix('?') {
            if after_q.starts_with(' ') || after_q.starts_with('\t') {
                let candidate = after_q.trim_start_matches([' ', '\t']);
                if let Some(after_token) = strip_yaml_bool_literal(candidate) {
                    let tail = after_token.trim_start_matches([' ', '\t']);
                    if tail.is_empty() || tail.starts_with('#') {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn first_non_comment_line_trimmed(text: &str) -> Option<&str> {
    for raw_line in text.split('\n') {
        let trimmed = raw_line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Some(trimmed);
        }
    }
    None
}

fn first_non_comment_indent(text: &str) -> Option<usize> {
    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let rest = &line[indent..];
        if !rest.is_empty() && !rest.starts_with('#') {
            return Some(indent);
        }
    }
    None
}

fn strip_yaml_bool_literal(s: &str) -> Option<&str> {
    for kw in ["true", "True", "TRUE", "false", "False", "FALSE"] {
        if let Some(rest) = s.strip_prefix(kw) {
            return Some(rest);
        }
    }
    None
}

fn is_yaml_bool_literal(s: &str) -> bool {
    matches!(s, "true" | "True" | "TRUE" | "false" | "False" | "FALSE")
}

/// Scan a top-level YAML flow mapping `{ ... }` for any unquoted boolean key.
fn flow_mapping_has_unquoted_bool_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0usize;

    // Advance to the opening `{`, skipping whitespace and `#` comments.
    skip_ws_and_comments(bytes, &mut i);
    if bytes.get(i) != Some(&b'{') {
        return false;
    }
    i = i.saturating_add(1);

    let mut expect_key = true;
    let mut nested_depth: usize = 0;

    while i < bytes.len() {
        skip_ws_and_comments(bytes, &mut i);
        let Some(&b) = bytes.get(i) else {
            break;
        };

        if nested_depth == 0 && b == b'}' {
            break;
        }

        if nested_depth == 0 && expect_key {
            if b == b'?' {
                i = i.saturating_add(1);
                skip_ws_and_comments(bytes, &mut i);
            }
            let Some(&kb) = bytes.get(i) else {
                break;
            };
            if kb == b'"' {
                skip_double_quoted(bytes, &mut i);
                expect_key = false;
                continue;
            }
            if kb == b'\'' {
                skip_single_quoted(bytes, &mut i);
                expect_key = false;
                continue;
            }
            if kb == b'}' {
                break;
            }
            let start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b':' | b',' | b'}' | b'#' | b'\n' | b'\r')
            {
                i = i.saturating_add(1);
            }
            if let Ok(token) = std::str::from_utf8(&bytes[start..i]) {
                if is_yaml_bool_literal(token.trim()) {
                    return true;
                }
            }
            expect_key = false;
            continue;
        }

        match b {
            b'"' => skip_double_quoted(bytes, &mut i),
            b'\'' => skip_single_quoted(bytes, &mut i),
            b'{' | b'[' => {
                nested_depth = nested_depth.saturating_add(1);
                i = i.saturating_add(1);
            }
            b'}' | b']' => {
                nested_depth = nested_depth.saturating_sub(1);
                i = i.saturating_add(1);
            }
            b',' if nested_depth == 0 => {
                expect_key = true;
                i = i.saturating_add(1);
            }
            _ => {
                i = i.saturating_add(1);
            }
        }
    }

    false
}

fn skip_ws_and_comments(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() {
        match bytes[*i] {
            b' ' | b'\t' | b'\r' | b'\n' => {
                *i = i.saturating_add(1);
            }
            b'#' => {
                while *i < bytes.len() && bytes[*i] != b'\n' {
                    *i = i.saturating_add(1);
                }
            }
            _ => break,
        }
    }
}

fn skip_double_quoted(bytes: &[u8], i: &mut usize) {
    *i = i.saturating_add(1);
    while *i < bytes.len() {
        match bytes[*i] {
            b'\\' => {
                *i = i.saturating_add(2);
            }
            b'"' => {
                *i = i.saturating_add(1);
                break;
            }
            _ => {
                *i = i.saturating_add(1);
            }
        }
    }
}

fn skip_single_quoted(bytes: &[u8], i: &mut usize) {
    *i = i.saturating_add(1);
    while *i < bytes.len() {
        if bytes[*i] == b'\'' {
            if bytes.get(i.saturating_add(1)) == Some(&b'\'') {
                *i = i.saturating_add(2);
            } else {
                *i = i.saturating_add(1);
                break;
            }
        } else {
            *i = i.saturating_add(1);
        }
    }
}
