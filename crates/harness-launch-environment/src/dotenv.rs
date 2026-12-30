//! `.env` text parser (aligned with Node `util.parseEnv` / `process.loadEnvFile`),
//! bootstrap-only variable rejection guard, and layered snapshot builder.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:138-163`
//!     (`BOOTSTRAP_NAMES`, `BOOTSTRAP_PREFIXES`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:165-200`
//!     (`HOME_LAYER_PROXY_NAMES`, `HOME_LAYER_ENDPOINT_NAMES`,
//!     `isHomeLayerRouteName`, `isBootstrapOnly`)
//!   - `upstream/dsh/packages/boot/app-boot/src/index.ts:202-284`
//!     (`readEnvLayer`, `parseEnv` call, bootstrap rejection before applying
//!     anything, `loadLayeredEnv` layer assembly)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure text parsing
//!     and validation; caller injects `.env` file contents, paths, `is_home`
//!     flag, `process` values, and `LaunchPlatform`; zero FS/env/cwd reads)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 byte/count bounds, checked
//!     arithmetic, slice-safe `.get(...)` scanning with zero direct indexing,
//!     redacted `Debug` never printing secret values or raw file contents)

use std::collections::BTreeMap;
use std::fmt;

use crate::error::{
    BootstrapRejectionReason, LaunchEnvironmentError, LaunchEnvironmentErrorCode,
    RejectedBootstrapVar,
};
use crate::snapshot::{
    checked_add_bytes, create_launch_environment_snapshot_with_limits, validate_entry_pair,
    validate_layer_path, LaunchEnvironmentLayerInput, LaunchEnvironmentLimits,
    LaunchEnvironmentSnapshot, LaunchEnvironmentSource, LaunchPlatform,
};

/// Exact variable names no discovered `.env` file may set (matched case-insensitively),
/// except for the home-layer route exemptions (`upstream/dsh/packages/boot/app-boot/src/index.ts:138-160`).
pub const BOOTSTRAP_NAMES: &[&str] = &[
    // Process launch and module resolution.
    "PATH",
    "HOME",
    "USERPROFILE",
    "SHELL",
    "NODE_OPTIONS",
    "NODE_PATH",
    "NODE_EXTRA_CA_CERTS",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    // Interpreter startup hooks.
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PERL5OPT",
    "PERL5LIB",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "PYTHONHOME",
    // Version-control hooks, config redirects, and ambient command selectors.
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_COUNT",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "BROWSER",
    // Network reach and trust.
    "DEEPSEEK_BASE_URL",
    "DEEPSEEK_SEARCH_BASE_URL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_TLS_REJECT_UNAUTHORIZED",
];

/// Name prefixes no discovered `.env` file may set (matched case-insensitively)
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:163`).
pub const BOOTSTRAP_PREFIXES: &[&str] = &["DSH_", "XDG_", "DYLD_", "BASH_FUNC_"];

/// Proxy names the Harness-home `.env` may set in any letter case
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:166`).
pub const HOME_LAYER_PROXY_NAMES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"];

/// DeepSeek endpoint names the Harness-home `.env` may set ONLY in exact uppercase spelling
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:172`).
pub const HOME_LAYER_ENDPOINT_NAMES: &[&str] = &["DEEPSEEK_BASE_URL", "DEEPSEEK_SEARCH_BASE_URL"];

/// Whether the Harness-home `.env` alone may set `name`
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:183-185`).
///
/// Accepts [`HOME_LAYER_PROXY_NAMES`] in any letter case and
/// [`HOME_LAYER_ENDPOINT_NAMES`] only in exact uppercase spelling. CA and TLS
/// trust names (`SSL_CERT_FILE`, `NODE_TLS_REJECT_UNAUTHORIZED`, etc.) remain
/// refused everywhere.
pub fn is_home_layer_route_name(name: &str) -> bool {
    let upper = name.to_uppercase();
    HOME_LAYER_PROXY_NAMES.contains(&upper.as_str()) || HOME_LAYER_ENDPOINT_NAMES.contains(&name)
}

/// Whether `name` is reserved for the inherited process environment
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:194-197`).
pub fn is_bootstrap_only(name: &str) -> bool {
    let upper = name.to_uppercase();
    BOOTSTRAP_NAMES.contains(&upper.as_str())
        || BOOTSTRAP_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

/// Classify whether `name` is rejected in a `.env` file (`is_home == true` for
/// the Harness-home directory, `false` for a project directory)
/// (`upstream/dsh/packages/boot/app-boot/src/index.ts:229-245`).
///
/// Returns `None` when `name` is allowed in this layer, or `Some(reason)` when
/// rejected.
pub fn classify_bootstrap_name(name: &str, is_home: bool) -> Option<BootstrapRejectionReason> {
    if !is_bootstrap_only(name) {
        return None;
    }
    let home_layer_name = is_home_layer_route_name(name);
    if is_home && home_layer_name {
        return None;
    }
    if home_layer_name {
        return Some(BootstrapRejectionReason::HomeLayerRouteDisallowedInProject);
    }
    let upper = name.to_uppercase();
    if let Some(&canonical) = HOME_LAYER_ENDPOINT_NAMES
        .iter()
        .find(|&&endpoint| endpoint == upper.as_str())
    {
        return Some(BootstrapRejectionReason::HomeLayerEndpointRequiresExactSpelling { canonical });
    }
    Some(BootstrapRejectionReason::AlwaysBootstrapOnly)
}

/// Caller-injected `.env` file input (`app-boot/src/index.ts:212-248`).
///
/// `Debug` prints only `path_bytes`, `content_bytes`, and `is_home` — never raw
/// content or raw path.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DotenvLayerInput<'a> {
    /// Path of the `.env` file (stored in snapshot entries for this layer).
    pub path: &'a str,
    /// UTF-8 contents of the `.env` file.
    pub content: &'a str,
    /// Whether this file lives in the Harness home directory (`app-boot/src/index.ts:215`).
    /// The home-layer proxy/endpoint exemption follows this flag, not the layer name.
    pub is_home: bool,
}

impl fmt::Debug for DotenvLayerInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DotenvLayerInput")
            .field("path_bytes", &self.path.len())
            .field("content_bytes", &self.content.len())
            .field("is_home", &self.is_home)
            .finish()
    }
}

/// Parsed `.env` key-value entries with malformed-line count
/// (`app-boot/src/index.ts:227`, Node `util.parseEnv` semantics).
///
/// `Debug` prints only `entry_count`, `skipped_lines`, and `max_name_bytes` —
/// never secret values or raw variable names.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ParsedDotenv {
    /// Deduplicated `(name, value)` pairs in first-seen key order (later
    /// assignments to the same exact key overwrite the earlier value).
    pub entries: Vec<(String, String)>,
    /// Number of malformed non-empty, non-comment lines skipped (missing `=` or empty key).
    pub skipped_lines: usize,
}

impl ParsedDotenv {
    /// Look up one exact key in parsed entries.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Convert into a `BTreeMap<String, String>`.
    pub fn to_map(&self) -> BTreeMap<String, String> {
        self.entries.iter().cloned().collect()
    }
}

impl fmt::Debug for ParsedDotenv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let max_name_bytes = self
            .entries
            .iter()
            .map(|(k, _)| k.len())
            .max()
            .unwrap_or(0);
        f.debug_struct("ParsedDotenv")
            .field("entry_count", &self.entries.len())
            .field("skipped_lines", &self.skipped_lines)
            .field("max_name_bytes", &max_name_bytes)
            .finish()
    }
}

/// Parse `.env` text using default Bar v2 limits
/// (`app-boot/src/index.ts:227`, aligned with Node `util.parseEnv` / `process.loadEnvFile`).
///
/// Supports:
/// - `KEY=VALUE`, empty values (`KEY=`, `KEY=   `, `KEY= # comment`, `KEY=""`, `KEY=''`, `KEY=`` `)
/// - Optional `export ` prefix (`export KEY=VAL`, `  export   KEY=VAL`; `export=1` keeps key `"export"`)
/// - Single quotes (`'...'`), backticks (`` `...` ``), and double quotes (`"..."`), including
///   multiline values (`\r\n` normalized to `\n`; `\n` escape expanded in double quotes only)
/// - Full-line `#` comments, inline `#` comments on unquoted values, and blank lines
/// - Malformed lines (no `=`, or empty key) skipped and counted in `skipped_lines`
/// - Duplicate keys: later assignment wins
pub fn parse_dotenv(content: &str) -> Result<ParsedDotenv, LaunchEnvironmentError> {
    parse_dotenv_with_limits(content, LaunchEnvironmentLimits::default())
}

/// Same as [`parse_dotenv`] with explicit Bar v2 [`LaunchEnvironmentLimits`].
pub fn parse_dotenv_with_limits(
    content: &str,
    limits: LaunchEnvironmentLimits,
) -> Result<ParsedDotenv, LaunchEnvironmentError> {
    const LOC: &str = "harness-launch-environment::parse_dotenv (app-boot/src/index.ts:227)";
    limits.validate(LOC)?;

    if content.len() > limits.max_dotenv_bytes {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InputTooLarge,
            format!(".env input <= {} bytes", limits.max_dotenv_bytes),
            format!("input_bytes={}", content.len()),
            LOC,
            "keep .env file size within max_dotenv_bytes",
        ));
    }
    if content.as_bytes().contains(&0) {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidInput,
            ".env input without NUL bytes",
            format!("input_bytes={}", content.len()),
            LOC,
            "remove NUL bytes from the .env file",
        ));
    }

    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut pos: usize = 0;

    let mut entries: Vec<(String, String)> = Vec::new();
    let mut key_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut total_bytes: usize = 0;
    let mut skipped_lines: usize = 0;

    while pos < len {
        let iter_start = pos;

        // Skip leading whitespace and blank lines.
        while let Some(&b) = bytes.get(pos) {
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                pos = pos.saturating_add(1);
            } else {
                break;
            }
        }
        if pos >= len {
            break;
        }

        // Full-line comment.
        if bytes.get(pos) == Some(&b'#') {
            pos = advance_past_line(bytes, pos);
            continue;
        }

        // Locate end of the current physical line (excluding '\n' and preceding '\r').
        let raw_line_end = find_line_end(bytes, pos);
        let next_line_start = if bytes.get(raw_line_end) == Some(&b'\n') {
            raw_line_end.saturating_add(1)
        } else {
            raw_line_end
        };
        let line_end = strip_trailing_cr(bytes, pos, raw_line_end);

        // Locate first '=' on this line.
        let Some(eq_rel) = bytes
            .get(pos..line_end)
            .and_then(|slice| slice.iter().position(|&b| b == b'='))
        else {
            skipped_lines = skipped_lines.saturating_add(1);
            pos = next_line_start;
            if pos <= iter_start {
                break;
            }
            continue;
        };
        let eq_pos = pos.saturating_add(eq_rel);

        // Extract and normalize key (including optional `export ` prefix).
        let raw_key = content.get(pos..eq_pos).unwrap_or("");
        let mut key = trim_horizontal_ws(raw_key);
        if let Some(rest) = key.strip_prefix("export ") {
            key = trim_horizontal_ws(rest);
        }
        if key.is_empty() {
            skipped_lines = skipped_lines.saturating_add(1);
            pos = next_line_start;
            if pos <= iter_start {
                break;
            }
            continue;
        }

        // Skip horizontal whitespace after '=' without crossing newline.
        let mut val_start = eq_pos.saturating_add(1);
        while val_start < line_end {
            match bytes.get(val_start) {
                Some(b' ') | Some(b'\t') => val_start = val_start.saturating_add(1),
                _ => break,
            }
        }

        let (value, next_pos) = if val_start >= line_end {
            (String::new(), next_line_start)
        } else {
            match bytes.get(val_start) {
                Some(&quote @ (b'"' | b'\'' | b'`')) => {
                    let body_start = val_start.saturating_add(1);
                    if let Some(close_rel) = bytes
                        .get(body_start..len)
                        .and_then(|rest| rest.iter().position(|&b| b == quote))
                    {
                        let close_pos = body_start.saturating_add(close_rel);
                        let raw_quoted = content.get(body_start..close_pos).unwrap_or("");
                        let normalized = normalize_quoted_value(raw_quoted, quote == b'"');
                        let after_quote = close_pos.saturating_add(1);
                        (normalized, advance_past_line(bytes, after_quote))
                    } else {
                        // Unclosed quote: match Node `util.parseEnv` by treating the
                        // remainder of the current physical line literally (including
                        // the opening quote), trimmed of trailing horizontal whitespace.
                        let raw_rest = content.get(val_start..line_end).unwrap_or("");
                        (trim_end_horizontal_ws(raw_rest).to_string(), next_line_start)
                    }
                }
                _ => {
                    let raw_unquoted = content.get(val_start..line_end).unwrap_or("");
                    let without_comment = match raw_unquoted.find('#') {
                        Some(hash_idx) => raw_unquoted.get(..hash_idx).unwrap_or(""),
                        None => raw_unquoted,
                    };
                    (
                        trim_end_horizontal_ws(without_comment).to_string(),
                        next_line_start,
                    )
                }
            }
        };

        validate_entry_pair(
            key,
            &value,
            limits.max_name_bytes,
            limits.max_value_bytes,
            LOC,
        )?;

        if let Some(&existing_idx) = key_index.get(key) {
            if let Some((_, existing_val)) = entries.get_mut(existing_idx) {
                total_bytes = total_bytes.saturating_sub(existing_val.len());
                total_bytes = checked_add_bytes(total_bytes, value.len(), limits.max_total_bytes, LOC)?;
                *existing_val = value;
            }
        } else {
            let next_count = entries.len().checked_add(1).ok_or_else(|| {
                LaunchEnvironmentError::new(
                    LaunchEnvironmentErrorCode::LimitExceeded,
                    format!("entries per layer <= {}", limits.max_entries_per_layer),
                    "entry_count=overflow",
                    LOC,
                    "reduce .env entries within max_entries_per_layer",
                )
            })?;
            if next_count > limits.max_entries_per_layer {
                return Err(LaunchEnvironmentError::new(
                    LaunchEnvironmentErrorCode::LimitExceeded,
                    format!("entries per layer <= {}", limits.max_entries_per_layer),
                    format!("entry_count={next_count}"),
                    LOC,
                    "reduce .env entries within max_entries_per_layer",
                ));
            }
            let pair_bytes = checked_add_bytes(key.len(), value.len(), limits.max_total_bytes, LOC)?;
            total_bytes = checked_add_bytes(total_bytes, pair_bytes, limits.max_total_bytes, LOC)?;
            let idx = entries.len();
            key_index.insert(key.to_string(), idx);
            entries.push((key.to_string(), value));
        }

        pos = next_pos;
        if pos <= iter_start {
            break;
        }
    }

    Ok(ParsedDotenv {
        entries,
        skipped_lines,
    })
}

/// Audit parsed `.env` entries for bootstrap-only violations without failing
/// (`app-boot/src/index.ts:228-246`).
///
/// Returned reports contain ONLY variable names, source, and reason — never values.
pub fn audit_dotenv_entries(
    source: LaunchEnvironmentSource,
    is_home: bool,
    entries: &[(String, String)],
) -> Vec<RejectedBootstrapVar> {
    let mut rejected = Vec::new();
    for (name, _) in entries {
        if let Some(reason) = classify_bootstrap_name(name, is_home) {
            rejected.push(RejectedBootstrapVar {
                name: name.clone(),
                source,
                reason,
            });
        }
    }
    rejected
}

/// Reject a `.env` entry list if any entry attempts to set a bootstrap-only
/// variable (`app-boot/src/index.ts:228-246`).
pub fn validate_dotenv_entries(
    source: LaunchEnvironmentSource,
    is_home: bool,
    entries: &[(String, String)],
) -> Result<(), LaunchEnvironmentError> {
    const LOC: &str = "harness-launch-environment::validate_dotenv_entries (app-boot/src/index.ts:228-246)";
    if source == LaunchEnvironmentSource::Process {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidLayer,
            "project-env or user-env layer for .env validation",
            "source=process",
            LOC,
            "validate .env entries only for project-env or user-env layers",
        ));
    }
    let rejected = audit_dotenv_entries(source, is_home, entries);
    if !rejected.is_empty() {
        return Err(LaunchEnvironmentError::bootstrap_rejected(rejected, LOC));
    }
    Ok(())
}

/// Parse one `.env` file input and reject any bootstrap-only names before any
/// entry enters a layer (`app-boot/src/index.ts:212-248`).
pub fn parse_and_validate_dotenv_layer(
    source: LaunchEnvironmentSource,
    input: &DotenvLayerInput<'_>,
    limits: LaunchEnvironmentLimits,
) -> Result<LaunchEnvironmentLayerInput, LaunchEnvironmentError> {
    const LOC: &str = "harness-launch-environment::parse_and_validate_dotenv_layer (app-boot/src/index.ts:212-248)";
    limits.validate(LOC)?;
    if source == LaunchEnvironmentSource::Process {
        return Err(LaunchEnvironmentError::new(
            LaunchEnvironmentErrorCode::InvalidLayer,
            "project-env or user-env layer for .env input",
            "source=process",
            LOC,
            "pass LaunchEnvironmentSource::ProjectEnv or UserEnv for .env files",
        ));
    }
    validate_layer_path(input.path, limits.max_path_bytes, LOC)?;

    let parsed = parse_dotenv_with_limits(input.content, limits)?;
    let rejected = audit_dotenv_entries(source, input.is_home, &parsed.entries);
    if !rejected.is_empty() {
        return Err(LaunchEnvironmentError::bootstrap_rejected(rejected, LOC));
    }

    Ok(LaunchEnvironmentLayerInput {
        source,
        path: Some(input.path.to_string()),
        values: parsed.entries,
    })
}

/// Build the full layered launch environment snapshot (`process` > `project-env`
/// > `user-env`) from explicitly injected process values and optional `.env`
/// texts (`app-boot/src/index.ts:260-284`).
///
/// Both `.env` layers are parsed and checked against the bootstrap-only guard
/// BEFORE constructing the snapshot, so a rejected name in either file fails
/// closed and never enters any snapshot.
pub fn build_layered_launch_environment(
    process_values: &BTreeMap<String, String>,
    project_env: Option<&DotenvLayerInput<'_>>,
    user_env: Option<&DotenvLayerInput<'_>>,
    platform: LaunchPlatform,
    limits: LaunchEnvironmentLimits,
) -> Result<LaunchEnvironmentSnapshot, LaunchEnvironmentError> {
    const LOC: &str = "harness-launch-environment::build_layered_launch_environment (app-boot/src/index.ts:260-284)";
    limits.validate(LOC)?;

    // Parse and validate both `.env` layers first (`app-boot/src/index.ts:268-269`).
    let project_layer = match project_env {
        Some(spec) => Some(parse_and_validate_dotenv_layer(
            LaunchEnvironmentSource::ProjectEnv,
            spec,
            limits,
        )?),
        None => None,
    };
    let user_layer = match user_env {
        Some(spec) => Some(parse_and_validate_dotenv_layer(
            LaunchEnvironmentSource::UserEnv,
            spec,
            limits,
        )?),
        None => None,
    };

    let mut layers = Vec::with_capacity(3);
    layers.push(LaunchEnvironmentLayerInput::from_map(
        LaunchEnvironmentSource::Process,
        None,
        process_values,
    ));
    if let Some(layer) = project_layer {
        layers.push(layer);
    }
    if let Some(layer) = user_layer {
        layers.push(layer);
    }

    create_launch_environment_snapshot_with_limits(&layers, platform, limits)
}

fn find_line_end(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    while let Some(&b) = bytes.get(i) {
        if b == b'\n' {
            return i;
        }
        i = i.saturating_add(1);
    }
    bytes.len()
}

fn advance_past_line(bytes: &[u8], start: usize) -> usize {
    let end = find_line_end(bytes, start);
    if bytes.get(end) == Some(&b'\n') {
        end.saturating_add(1)
    } else {
        end
    }
}

fn strip_trailing_cr(bytes: &[u8], start: usize, end: usize) -> usize {
    if end > start && bytes.get(end.saturating_sub(1)) == Some(&b'\r') {
        end.saturating_sub(1)
    } else {
        end
    }
}

fn trim_horizontal_ws(s: &str) -> &str {
    s.trim_matches(|c| c == ' ' || c == '\t')
}

fn trim_end_horizontal_ws(s: &str) -> &str {
    s.trim_end_matches(|c| c == ' ' || c == '\t')
}

/// Normalize `\r\n` -> `\n` inside quoted values, and expand `\n` -> newline in
/// double-quoted values only (matching Node `util.parseEnv` / `node_dotenv.cc`).
fn normalize_quoted_value(raw: &str, expand_backslash_n: bool) -> String {
    let normalized = raw.replace("\r\n", "\n");
    if expand_backslash_n {
        normalized.replace("\\n", "\n")
    } else {
        normalized
    }
}
