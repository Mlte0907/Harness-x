//! Pure-`std` tmux `display-message` query command construction, output parsing, pane-tree
//! layout nesting-depth validation, UTF-8 safe truncation, and state/reading rendering.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/tmux-context/src/index.ts:48-154`
//!     (`TMUX_FIELDS`, `TmuxLocation`, `READING_PREFIX`, `FIELD_SEP`, `queryTmuxLocation`
//!     command format & stdout parsing, `renderState`, `renderReading`)
//!   - `upstream/dsh/packages/context/tmux-context/tests/tmux-context.spec.ts:214-260,360-396`
//!     (exact rendering format, tty matching command, nonzero exit, wrong field count, empty paneId)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero process/shell/env I/O; caller executes the
//!     command and injects `exit_code` and `stdout`)
//!   - `upstream/blood-guide/traps.txt:19-28` (UTF-8 char-boundary truncation, layout nesting
//!     depth cap `MAX_LAYOUT_NESTING_DEPTH`, stdout/field byte caps, checked arithmetic, zero
//!     panics on all public APIs)
//!   - `AGENTS.md` §6 (manual `Debug` redacts tmux session/window names, pane IDs, and layouts)

use std::fmt;

use crate::error::{TmuxContextError, TmuxContextErrorCode};

/// Eight tab-separated tmux format fields in exact query order (`index.ts:48-57`).
pub const TMUX_FIELDS: [&str; 8] = [
    "#{session_name}",
    "#{window_index}",
    "#{window_name}",
    "#{pane_index}",
    "#{pane_id}",
    "#{window_active}",
    "#{pane_active}",
    "#{window_layout}",
];

/// Literal two-character `\t` separator emitted verbatim by tmux (`index.ts:77`).
pub const FIELD_SEP: &str = "\\t";

/// Prefix marking the volatile turn preamble line of a rendered reading (`index.ts:70`).
pub const READING_PREFIX: &str = "tmux location (turn ";

/// Maximum stdout bytes accepted by [`parse_tmux_output`] (DoS cap).
pub const MAX_STDOUT_BYTES: usize = 65_536;

/// Maximum UTF-8 bytes accepted for each non-layout tmux field (DoS cap).
pub const MAX_FIELD_BYTES: usize = 4_096;

/// Maximum UTF-8 bytes accepted for `window_layout` (DoS cap).
pub const MAX_LAYOUT_BYTES: usize = 16_384;

/// Maximum pane-tree `{...}` / `[...]` nesting depth accepted in `window_layout` (depth cap).
pub const MAX_LAYOUT_NESTING_DEPTH: usize = 64;

/// Structured tmux location parsed from one `display-message` reading (`index.ts:60-69`).
///
/// Manual `Debug` redacts all raw tmux values (prints byte lengths only).
#[derive(Clone, PartialEq, Eq)]
pub struct TmuxLocation {
    pub session_name: String,
    pub window_index: String,
    pub window_name: String,
    pub pane_index: String,
    pub pane_id: String,
    pub window_active: String,
    pub pane_active: String,
    pub window_layout: String,
}

impl fmt::Debug for TmuxLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TmuxLocation")
            .field("session_name_bytes", &self.session_name.len())
            .field("window_index_bytes", &self.window_index.len())
            .field("window_name_bytes", &self.window_name.len())
            .field("pane_index_bytes", &self.pane_index.len())
            .field("pane_id_bytes", &self.pane_id.len())
            .field("window_active_bytes", &self.window_active.len())
            .field("pane_active_bytes", &self.pane_active.len())
            .field("window_layout_bytes", &self.window_layout.len())
            .finish()
    }
}

/// Build the read-only shell command that verifies `$TMUX_PANE` against `process_id`'s
/// controlling TTY before querying the eight tmux fields (`index.ts:95-103`).
///
/// Pure string construction — performs zero process I/O. Fails closed when `process_id == 0`.
pub fn build_tmux_query_command(process_id: u32) -> Result<String, TmuxContextError> {
    let location =
        "harness-tmux-context::parser::build_tmux_query_command (upstream: index.ts:95-103)";
    if process_id == 0 {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "process_id must be a positive PID",
            "process_id >= 1",
            "0",
            location,
            "pass the agent process's non-zero PID",
        ));
    }
    let format = TMUX_FIELDS.join(FIELD_SEP);
    Ok([
        "[ -n \"$TMUX_PANE\" ] || exit 1".to_owned(),
        format!("self_tty=$(ps -o tty= -p {process_id} | tr -d ' ')"),
        "[ -n \"$self_tty\" ] || exit 1".to_owned(),
        "pane_tty=$(tmux display-message -t \"$TMUX_PANE\" -p '#{pane_tty}') || exit 1".to_owned(),
        "[ \"$pane_tty\" = \"/dev/$self_tty\" ] || exit 1".to_owned(),
        format!("exec tmux display-message -t \"$TMUX_PANE\" -p '{format}'"),
    ]
    .join("\n"))
}

/// Validate balanced `{...}` / `[...]` pane-tree nesting depth in a tmux `window_layout` string
/// (Bar v2 depth bound). Returns the maximum observed nesting depth on success.
pub fn validate_layout_nesting_depth(
    layout: &str,
    max_depth: usize,
) -> Result<usize, TmuxContextError> {
    let location =
        "harness-tmux-context::parser::validate_layout_nesting_depth (upstream: index.ts:56,120-136)";
    if layout.len() > MAX_LAYOUT_BYTES {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "tmux window_layout exceeds MAX_LAYOUT_BYTES",
            format!("<= {MAX_LAYOUT_BYTES} bytes"),
            format!("{} bytes", layout.len()),
            location,
            "truncate or reject oversized tmux window_layout output",
        ));
    }
    let mut stack: Vec<u8> = Vec::new();
    let mut observed_max: usize = 0;
    for byte in layout.bytes() {
        match byte {
            b'{' | b'[' => {
                let next_depth = stack.len().checked_add(1).ok_or_else(|| {
                    TmuxContextError::new(
                        TmuxContextErrorCode::TmuxContextInvalidInput,
                        "tmux window_layout nesting depth overflow",
                        format!("depth <= {max_depth}"),
                        "overflow",
                        location,
                        "reject deeply nested tmux layout strings",
                    )
                })?;
                if next_depth > max_depth {
                    return Err(TmuxContextError::new(
                        TmuxContextErrorCode::TmuxContextInvalidInput,
                        "tmux window_layout nesting depth exceeds limit",
                        format!("depth <= {max_depth}"),
                        format!("depth >= {next_depth}"),
                        location,
                        "reject or bound deeply nested tmux pane layouts",
                    ));
                }
                stack.push(byte);
                if next_depth > observed_max {
                    observed_max = next_depth;
                }
            }
            b'}' => {
                if stack.pop() != Some(b'{') {
                    return Err(TmuxContextError::new(
                        TmuxContextErrorCode::TmuxContextInvalidInput,
                        "tmux window_layout has unbalanced closing brace",
                        "balanced '{'/'}' and '['/']' pane tree",
                        "unmatched '}'",
                        location,
                        "verify tmux display-message window_layout output",
                    ));
                }
            }
            b']' => {
                if stack.pop() != Some(b'[') {
                    return Err(TmuxContextError::new(
                        TmuxContextErrorCode::TmuxContextInvalidInput,
                        "tmux window_layout has unbalanced closing bracket",
                        "balanced '{'/'}' and '['/']' pane tree",
                        "unmatched ']'",
                        location,
                        "verify tmux display-message window_layout output",
                    ));
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "tmux window_layout has unclosed pane-tree delimiters",
            "balanced '{'/'}' and '['/']' pane tree",
            format!("{} unclosed delimiter(s)", stack.len()),
            location,
            "verify tmux display-message window_layout output",
        ));
    }
    Ok(observed_max)
}

/// Parse one injected tmux `display-message` execution result (`index.ts:112-136`).
///
/// Returns `Ok(None)` when `exit_code != 0`, when the first line does not split into exactly
/// 8 `\\t`-delimited fields, or when `pane_id` is empty (matching upstream no-op paths).
/// Fails closed with `Err(TmuxContextInvalidInput)` when stdout/field lengths or layout nesting
/// depth exceed DoS limits, or when NUL bytes are present.
pub fn parse_tmux_output(
    exit_code: i32,
    stdout: &str,
) -> Result<Option<TmuxLocation>, TmuxContextError> {
    let location =
        "harness-tmux-context::parser::parse_tmux_output (upstream: index.ts:112-136)";
    if exit_code != 0 {
        return Ok(None);
    }
    if stdout.len() > MAX_STDOUT_BYTES {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "tmux stdout exceeds MAX_STDOUT_BYTES",
            format!("<= {MAX_STDOUT_BYTES} bytes"),
            format!("{} bytes", stdout.len()),
            location,
            "enforce stdoutMaxBytes before parsing tmux output",
        ));
    }
    if stdout.contains('\0') {
        return Err(TmuxContextError::new(
            TmuxContextErrorCode::TmuxContextInvalidInput,
            "tmux stdout contains NUL byte",
            "UTF-8 stdout without NUL bytes",
            format!("{} bytes with NUL", stdout.len()),
            location,
            "reject binary or NUL-containing tmux output",
        ));
    }
    let line = stdout.split('\n').next().unwrap_or("");
    let parts: Vec<&str> = line.split(FIELD_SEP).collect();
    if parts.len() != TMUX_FIELDS.len() {
        return Ok(None);
    }
    let [session_name, window_index, window_name, pane_index, pane_id, window_active, pane_active, window_layout] =
        [
            parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7],
        ];
    if pane_id.is_empty() {
        return Ok(None);
    }
    for (idx, field) in parts[..7].iter().enumerate() {
        if field.len() > MAX_FIELD_BYTES {
            return Err(TmuxContextError::new(
                TmuxContextErrorCode::TmuxContextInvalidInput,
                "tmux field exceeds MAX_FIELD_BYTES",
                format!("<= {MAX_FIELD_BYTES} bytes"),
                format!("field[{idx}] ({} bytes)", field.len()),
                location,
                "bound tmux field lengths before parsing",
            ));
        }
    }
    validate_layout_nesting_depth(window_layout, MAX_LAYOUT_NESTING_DEPTH)?;

    Ok(Some(TmuxLocation {
        session_name: session_name.to_owned(),
        window_index: window_index.to_owned(),
        window_name: window_name.to_owned(),
        pane_index: pane_index.to_owned(),
        pane_id: pane_id.to_owned(),
        window_active: window_active.to_owned(),
        pane_active: pane_active.to_owned(),
        window_layout: window_layout.to_owned(),
    }))
}

/// JSON-escape one string matching ECMAScript `JSON.stringify` (`index.ts:145`).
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

/// Render the stable 2-line tmux state block compared for change suppression (`index.ts:143-149`).
pub fn render_state(location: &TmuxLocation) -> String {
    format!(
        "session {}, window {} {}, pane {} {}\nwindow active={}, pane active={}, layout {}",
        location.session_name,
        location.window_index,
        json_quote_str(&location.window_name),
        location.pane_index,
        location.pane_id,
        location.window_active,
        location.pane_active,
        location.window_layout,
    )
}

/// Render the full durable reading including the volatile turn preamble (`index.ts:152-154`).
pub fn render_reading(location: &TmuxLocation, turn: u64) -> String {
    format!("{READING_PREFIX}{turn}):\n{}", render_state(location))
}

/// Truncate a UTF-8 string to at most `max_bytes` bytes without splitting a character boundary.
/// Never panics for any `max_bytes` including `0` and multi-byte UTF-8.
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Render a durable reading and safely bound its UTF-8 byte length to `max_bytes`.
pub fn render_reading_bounded(location: &TmuxLocation, turn: u64, max_bytes: usize) -> String {
    let full = render_reading(location, turn);
    truncate_utf8_bytes(&full, max_bytes).to_owned()
}
