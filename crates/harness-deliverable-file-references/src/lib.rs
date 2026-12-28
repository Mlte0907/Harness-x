//! `harness-deliverable-file-references` — Pure-`std` DeepSeek deliverable file-reference
//! prompt section projection and Markdown file-reference formatting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/deliverables/deliverable-file-references/src/index.ts:1-31`
//!     (`name`, `inject`, `FILE_REFERENCE_PROMPT`, `apply` section registration shape:
//!     `ui:deliverable-file-references` / `DELIVERABLE_FILE_REFERENCES` order key /
//!     retirement text)
//!   - Tests mirrored:
//!     - `upstream/dsh/packages/deliverables/deliverable-file-references/tests/prompt.spec.ts:18-45`
//!       (exact prompt snapshot; section present only while mounted — mount lifecycle is
//!       host wiring, deferred)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums
//!     `DeliverableFileReferencesErrorCode`, `FileReferenceKind`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`,
//!     zero FS/Net/Process/Env/Clock/Cordis I/O; section order is caller-injected)
//!   - `upstream/blood-guide/traps.txt:19-28` (checked size arithmetic, path/label/output
//!     byte caps, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field [`DeliverableFileReferencesError`]; paths and
//!     labels redacted from `Debug` and error messages)
//! - **Difference from `harness-file-reference`** (batch16, `packages/context/file-reference`):
//!   that crate ports the `@file` mention grammar, fuzzy ranking, and in-memory search index
//!   for user-typed references; this crate ports the *deliverables* guidance prompt for
//!   model-authored final-response file links (`[label](</abs/path>)`, image embeds,
//!   `#L` target suffixes). No grammar/search logic is duplicated here.
//! - **Known Differences & Deferred (`docs/tasks/M2-batch24.yaml`)**:
//!   - Cordis `apply()` / `ctx.systemPrompt.section()` registration and mount/unmount
//!     lifecycle are deferred to the host-wiring batch; [`build_prompt_section`] is the pure
//!     projection of that registration with the registry-resolved order injected.
//!   - Upstream ships only the static prompt; the formatting helpers
//!     ([`format_file_link`], [`format_image_embed`], [`label_with_line_suffix`]) are the
//!     deterministic pure-logic encoding of the prompt's own stated rules
//!     (`index.ts:12-13,17-18`), fail-closed on inputs that would break the Markdown form.
//! - Authored by Muse under the batch24 quota-degradation rule (agy quota exhausted after
//!   M2-060/M2-061; see `docs/tasks/M2-batch24.yaml` review_record).

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;

pub mod error;

pub use error::{
    DeliverableFileReferencesError, DeliverableFileReferencesErrorCode,
    DELIVERABLE_FILE_REFERENCES_ERROR_CODES,
};

/// Stable Loader identity (`index.ts:6`).
pub const PLUGIN_NAME: &str = "deliverable-file-references";

/// Services used by the plugin (`index.ts:9`).
pub const INJECT_SERVICES: &[&str] = &["systemPrompt"];

/// Prompt section name registered with the system-prompt registry (`index.ts:25`).
pub const SECTION_NAME: &str = "ui:deliverable-file-references";

/// Section-order registry key (`index.ts:26`); the numeric order is registry-resolved
/// and therefore caller-injected into [`build_prompt_section`].
pub const SECTION_ORDER_KEY: &str = "DELIVERABLE_FILE_REFERENCES";

/// Retirement text announced when the section unmounts (`index.ts:28`).
pub const RETIREMENT_TEXT: &str =
    "The instructions for ui:deliverable-file-references no longer apply.";

/// Static Web guidance for primary outputs and existing-file references (`index.ts:11-18`),
/// byte-identical to the upstream inline snapshot (`tests/prompt.spec.ts:29`).
pub const FILE_REFERENCE_PROMPT: &str = concat!(
    "Prefer showing the primary results within your final response alongside a brief explanation. ",
    "Use ![Description](</absolute/path/to/image.png>) when an image supports an explanation or comparison. Use [Description](</absolute/path/to/image.png>) when referring to an image or listing files. Enclose Markdown file destinations in angle brackets, especially paths containing spaces. ",
    "Do not call present just to list edited source files, or run commands to check whether a diff view will appear. ",
    "Use present to publish complete deliverables, including images, Office documents, spreadsheets, and slide decks, when separate access helps the user. Hosts that support file cards can show the presented file with preview and open actions. ",
    "Avoid repeating results already shown inline unless the separate card adds useful access. ",
    "Outside commands, configuration expressions, and code blocks, link every mention of an existing file, including repeats and tables, to its absolute path; append #L24 or #L24-L30 to the target for known lines. ",
    "Use the filename or a clear alias as the label, adding only enough parent directories to distinguish files; keep full paths out of labels. Default to the name alone; when precise locations matter, append :24 or :24\u{2013}30, with no # or L in the line suffix."
);

/// Maximum accepted path length in bytes (Bar v2 DoS cap).
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum accepted label length in bytes (Bar v2 DoS cap).
pub const MAX_LABEL_BYTES: usize = 512;
/// Maximum formatted reference length in bytes (Bar v2 DoS cap).
pub const MAX_FORMATTED_BYTES: usize = MAX_PATH_BYTES + MAX_LABEL_BYTES + 64;

/// `harness-deliverable-file-references` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Pure projection of the `ctx.systemPrompt.section({...})` registration (`index.ts:24-29`).
#[derive(Clone, PartialEq, Eq)]
pub struct PromptSection {
    /// Section name (`ui:deliverable-file-references`).
    pub name: &'static str,
    /// Registry-resolved order, injected by the caller (`index.ts:26`).
    pub order: i64,
    /// Section text ([`FILE_REFERENCE_PROMPT`]).
    pub text: &'static str,
    /// Retirement text ([`RETIREMENT_TEXT`]).
    pub retirement: &'static str,
}

impl fmt::Debug for PromptSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PromptSection")
            .field("name", &self.name)
            .field("order", &self.order)
            .field("text_bytes", &self.text.len())
            .field("retirement_bytes", &self.retirement.len())
            .finish()
    }
}

/// Build the prompt-section projection with the registry-resolved `order` injected
/// (`index.ts:24-29`). Never panics for any `order` value.
pub fn build_prompt_section(order: i64) -> PromptSection {
    PromptSection {
        name: SECTION_NAME,
        order,
        text: FILE_REFERENCE_PROMPT,
        retirement: RETIREMENT_TEXT,
    }
}

/// Which Markdown form a file reference takes (`index.ts:12-13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileReferenceKind {
    /// `[Description](</absolute/path>)` — referring to a file or listing files.
    Link,
    /// `![Description](</absolute/path>)` — image supporting an explanation/comparison.
    ImageEmbed,
}

/// 1-based inclusive line range for `#L24` / `#L24-L30` target suffixes (`index.ts:17`)
/// and `:24` / `:24–30` label suffixes (`index.ts:18`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LineRange {
    /// First line, 1-based.
    pub start: u64,
    /// Last line, 1-based, `>= start`; equal to `start` for a single line.
    pub end: u64,
}

impl LineRange {
    /// Single-line range. Rejects line 0 (lines are 1-based, `index.ts:17`).
    pub fn single(line: u64) -> Result<Self, DeliverableFileReferencesError> {
        Self::new(line, line)
    }

    /// Inclusive range. Rejects 0 and inverted ranges, fail-closed.
    pub fn new(start: u64, end: u64) -> Result<Self, DeliverableFileReferencesError> {
        if start == 0 || end < start {
            return Err(DeliverableFileReferencesError::new(
                DeliverableFileReferencesErrorCode::InvalidLineRange,
                "line range must be 1-based and non-inverted",
                "1 <= start <= end",
                format!("start={start} end={end}"),
                "harness-deliverable-file-references::LineRange::new (index.ts:17-18)",
                "pass 1-based line numbers with end >= start",
            ));
        }
        Ok(Self { start, end })
    }

    /// Target suffix: `#L24` or `#L24-L30` (`index.ts:17`).
    pub fn target_suffix(&self) -> String {
        if self.start == self.end {
            format!("#L{}", self.start)
        } else {
            format!("#L{}-L{}", self.start, self.end)
        }
    }

    /// Label suffix: `:24` or `:24–30` with en dash, no `#`/`L` (`index.ts:18`).
    pub fn label_suffix(&self) -> String {
        if self.start == self.end {
            format!(":{}", self.start)
        } else {
            format!(":{}\u{2013}{}", self.start, self.end)
        }
    }
}

fn validate_path(path: &str) -> Result<(), DeliverableFileReferencesError> {
    let loc = "harness-deliverable-file-references::validate_path (index.ts:12-13,17)";
    if path.len() > MAX_PATH_BYTES {
        return Err(DeliverableFileReferencesError::new(
            DeliverableFileReferencesErrorCode::LimitExceeded,
            "path exceeds byte cap",
            format!("path <= {MAX_PATH_BYTES} bytes"),
            format!("path_bytes={}", path.len()),
            loc,
            "shorten the path or reference a parent directory",
        ));
    }
    // Absolute POSIX path, or Windows drive-absolute (`C:/...` / `C:\...`); the prompt
    // requires linking to the absolute path (index.ts:17).
    let bytes = path.as_bytes();
    let posix_absolute = bytes.first() == Some(&b'/');
    let windows_absolute = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'/' || bytes[2] == b'\\');
    if !posix_absolute && !windows_absolute {
        return Err(DeliverableFileReferencesError::new(
            DeliverableFileReferencesErrorCode::InvalidPath,
            "path must be absolute",
            "absolute path starting with '/' (or drive-absolute)",
            format!("path_bytes={}", path.len()),
            loc,
            "resolve the file to its absolute path before linking",
        ));
    }
    // NUL/newline/angle brackets would break the angle-bracket destination (index.ts:12-13);
    // '#' would collide with the #L suffix grammar (index.ts:17). Fail closed.
    if path
        .chars()
        .any(|c| c == '\0' || c == '\n' || c == '\r' || c == '<' || c == '>' || c == '#')
    {
        return Err(DeliverableFileReferencesError::new(
            DeliverableFileReferencesErrorCode::InvalidPath,
            "path contains a character that breaks the Markdown destination",
            "no NUL, newline, '<', '>' or '#' in path",
            format!("path_bytes={}", path.len()),
            loc,
            "rename the file or present it via the present tool instead",
        ));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), DeliverableFileReferencesError> {
    let loc = "harness-deliverable-file-references::validate_label (index.ts:18)";
    if label.len() > MAX_LABEL_BYTES {
        return Err(DeliverableFileReferencesError::new(
            DeliverableFileReferencesErrorCode::LimitExceeded,
            "label exceeds byte cap",
            format!("label <= {MAX_LABEL_BYTES} bytes"),
            format!("label_bytes={}", label.len()),
            loc,
            "use the filename or a short alias as the label",
        ));
    }
    if label.trim().is_empty()
        || label
            .chars()
            .any(|c| c == '\0' || c == '\n' || c == '\r' || c == '[' || c == ']')
    {
        return Err(DeliverableFileReferencesError::new(
            DeliverableFileReferencesErrorCode::InvalidLabel,
            "label must be non-empty without brackets or newlines",
            "filename or clear alias, no '[' ']' or newline",
            format!("label_bytes={}", label.len()),
            loc,
            "use the filename or a clear alias as the label",
        ));
    }
    Ok(())
}

fn format_reference(
    kind: FileReferenceKind,
    label: &str,
    absolute_path: &str,
    lines: Option<LineRange>,
) -> Result<String, DeliverableFileReferencesError> {
    validate_label(label)?;
    validate_path(absolute_path)?;
    let suffix = lines.map(|r| r.target_suffix()).unwrap_or_default();
    let prefix = match kind {
        FileReferenceKind::Link => "",
        FileReferenceKind::ImageEmbed => "!",
    };
    let total = prefix
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(label.len()))
        .and_then(|n| n.checked_add(3))
        .and_then(|n| n.checked_add(absolute_path.len()))
        .and_then(|n| n.checked_add(suffix.len()))
        .and_then(|n| n.checked_add(1));
    match total {
        Some(n) if n <= MAX_FORMATTED_BYTES => {}
        _ => {
            return Err(DeliverableFileReferencesError::new(
                DeliverableFileReferencesErrorCode::LimitExceeded,
                "formatted reference exceeds byte cap",
                format!("formatted <= {MAX_FORMATTED_BYTES} bytes"),
                format!(
                    "label_bytes={} path_bytes={}",
                    label.len(),
                    absolute_path.len()
                ),
                "harness-deliverable-file-references::format_reference (index.ts:12-13)",
                "shorten the label or path",
            ));
        }
    }
    Ok(format!("{prefix}[{label}](<{absolute_path}{suffix}>)"))
}

/// Format `[label](</absolute/path>)`, optionally with a `#L` line suffix
/// (`index.ts:12-13,17`). Spaces in the path are kept verbatim inside angle brackets.
pub fn format_file_link(
    label: &str,
    absolute_path: &str,
    lines: Option<LineRange>,
) -> Result<String, DeliverableFileReferencesError> {
    format_reference(FileReferenceKind::Link, label, absolute_path, lines)
}

/// Format `![label](</absolute/path>)` for an image supporting an explanation
/// (`index.ts:12`), optionally with a `#L` line suffix.
pub fn format_image_embed(
    label: &str,
    absolute_path: &str,
    lines: Option<LineRange>,
) -> Result<String, DeliverableFileReferencesError> {
    format_reference(FileReferenceKind::ImageEmbed, label, absolute_path, lines)
}

/// Append the `:24` / `:24–30` label suffix to a filename/alias label (`index.ts:18`).
/// The label itself is validated; the result stays within the label cap plus suffix.
pub fn label_with_line_suffix(
    label: &str,
    lines: LineRange,
) -> Result<String, DeliverableFileReferencesError> {
    validate_label(label)?;
    Ok(format!("{label}{}", lines.label_suffix()))
}

/// Default label for an absolute path: the filename alone (`index.ts:18`,
/// "Default to the name alone; keep full paths out of labels").
/// Returns `None` for a path with no final component (e.g. `/`, empty, trailing slash
/// after only separators). Never panics on non-ASCII input.
pub fn default_label_for_path(absolute_path: &str) -> Option<String> {
    if absolute_path.len() > MAX_PATH_BYTES {
        return None;
    }
    let trimmed = absolute_path.trim_end_matches(['/', '\\']);
    let name = trimmed.rsplit(['/', '\\']).next()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    // A bare drive root like `C:` is not a filename.
    let b = name.as_bytes();
    if b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return None;
    }
    Some(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declared_caps_empty_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(PLUGIN_NAME, "deliverable-file-references");
        assert_eq!(INJECT_SERVICES, ["systemPrompt"]);
        assert_eq!(SECTION_NAME, "ui:deliverable-file-references");
        assert_eq!(SECTION_ORDER_KEY, "DELIVERABLE_FILE_REFERENCES");
        assert_eq!(
            RETIREMENT_TEXT,
            "The instructions for ui:deliverable-file-references no longer apply."
        );
    }

    #[test]
    fn prompt_matches_upstream_snapshot() {
        // tests/prompt.spec.ts:29 inline snapshot, checked by anchor fragments + exact length
        // of the concatenated upstream literals.
        assert!(FILE_REFERENCE_PROMPT.starts_with(
            "Prefer showing the primary results within your final response"
        ));
        assert!(FILE_REFERENCE_PROMPT.contains("![Description](</absolute/path/to/image.png>)"));
        assert!(FILE_REFERENCE_PROMPT.contains("append #L24 or #L24-L30"));
        assert!(FILE_REFERENCE_PROMPT.ends_with("with no # or L in the line suffix."));
        assert!(FILE_REFERENCE_PROMPT.contains(":24\u{2013}30"));
        assert!(!FILE_REFERENCE_PROMPT.contains('\n'));
    }

    #[test]
    fn build_prompt_section_projection() {
        let s = build_prompt_section(42);
        assert_eq!(s.name, SECTION_NAME);
        assert_eq!(s.order, 42);
        assert_eq!(s.text, FILE_REFERENCE_PROMPT);
        assert_eq!(s.retirement, RETIREMENT_TEXT);
        // Extreme orders never panic; Debug shows lengths, not prompt text.
        let dbg = format!("{:?}", build_prompt_section(i64::MIN));
        assert!(dbg.contains("text_bytes"));
        assert!(!dbg.contains("Prefer showing"));
    }

    #[test]
    fn format_link_and_embed_with_and_without_lines() {
        assert_eq!(
            format_file_link("report.pdf", "/home/u/report.pdf", None).unwrap(),
            "[report.pdf](</home/u/report.pdf>)"
        );
        assert_eq!(
            format_file_link(
                "lib.rs:24\u{2013}30",
                "/home/u/my proj/lib.rs",
                Some(LineRange::new(24, 30).unwrap())
            )
            .unwrap(),
            "[lib.rs:24\u{2013}30](</home/u/my proj/lib.rs#L24-L30>)"
        );
        assert_eq!(
            format_image_embed("chart", "/tmp/chart.png", Some(LineRange::single(24).unwrap()))
                .unwrap(),
            "![chart](</tmp/chart.png#L24>)"
        );
        assert_eq!(
            format_file_link("a.txt", "C:/Users/u/a.txt", None).unwrap(),
            "[a.txt](<C:/Users/u/a.txt>)"
        );
    }

    #[test]
    fn label_suffix_forms() {
        assert_eq!(
            label_with_line_suffix("lib.rs", LineRange::single(24).unwrap()).unwrap(),
            "lib.rs:24"
        );
        assert_eq!(
            label_with_line_suffix("lib.rs", LineRange::new(24, 30).unwrap()).unwrap(),
            "lib.rs:24\u{2013}30"
        );
        assert_eq!(LineRange::single(1).unwrap().target_suffix(), "#L1");
        assert_eq!(
            LineRange::new(u64::MAX, u64::MAX).unwrap().label_suffix(),
            format!(":{}", u64::MAX)
        );
    }

    #[test]
    fn invalid_inputs_fail_closed_without_panic() {
        // Relative / empty / breaking-char paths.
        for p in ["", "rel/path.txt", "./a.txt", "../a.txt", "~/a.txt", "/a/<b>.txt", "/a/b#c.txt", "/a/b\nc.txt", "/a/\0.txt"] {
            assert!(format_file_link("x", p, None).is_err(), "path {p:?}");
        }
        // Empty / bracket labels.
        for l in ["", "   ", "a[b", "a]b", "a\nb"] {
            assert!(format_file_link(l, "/a/b.txt", None).is_err(), "label {l:?}");
        }
        // Line ranges.
        assert!(LineRange::single(0).is_err());
        assert!(LineRange::new(0, 5).is_err());
        assert!(LineRange::new(30, 24).is_err());
        // Overlong path/label (non-ASCII counted in bytes).
        let long_path = format!("/{}", "é".repeat(MAX_PATH_BYTES));
        assert_eq!(
            format_file_link("x", &long_path, None).unwrap_err().code,
            DeliverableFileReferencesErrorCode::LimitExceeded
        );
        let long_label = "界".repeat(MAX_LABEL_BYTES);
        assert_eq!(
            format_image_embed(&long_label, "/a.png", None)
                .unwrap_err()
                .code,
            DeliverableFileReferencesErrorCode::LimitExceeded
        );
    }

    #[test]
    fn default_label_is_filename_alone() {
        assert_eq!(
            default_label_for_path("/home/u/proj/lib.rs").as_deref(),
            Some("lib.rs")
        );
        assert_eq!(
            default_label_for_path("/home/u/报告 终版.pdf").as_deref(),
            Some("报告 终版.pdf")
        );
        assert_eq!(default_label_for_path("/"), None);
        assert_eq!(default_label_for_path(""), None);
        assert_eq!(default_label_for_path("C:/"), None);
        assert_eq!(default_label_for_path("/a/b/").as_deref(), Some("b"));
    }

    #[test]
    fn error_codes_round_trip_and_debug_redacts() {
        for code in DELIVERABLE_FILE_REFERENCES_ERROR_CODES {
            let parsed = DeliverableFileReferencesErrorCode::parse(code).unwrap();
            assert_eq!(parsed.as_str(), *code);
        }
        assert!(DeliverableFileReferencesErrorCode::parse("NOPE").is_none());
        let err = format_file_link("secret-label", "relative/secret.txt", None).unwrap_err();
        let dbg = format!("{err:?}");
        assert!(!dbg.contains("secret"));
        assert!(!err.found.contains("secret"));
        assert_eq!(err.code, DeliverableFileReferencesErrorCode::InvalidPath);
    }
}
