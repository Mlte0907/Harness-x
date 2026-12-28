//! `harness-tmux-context` — Pure-`std` DeepSeek tmux query command construction, output parsing,
//! layout nesting-depth validation, UTF-8 safe truncation, rendering, projection folding, and
//! change-suppression logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/tmux-context/src/index.ts:1-243`
//!     (`name`, `inject`, `Config`, `TMUX_FIELDS`, `TmuxLocation`, `READING_PREFIX`, `FIELD_SEP`,
//!     `queryTmuxLocation` command & output parsing, `renderState`, `renderReading`,
//!     `validateRefreshInterval`, `tmuxContext` projection fold, pre-step gating & suppression)
//!   - `upstream/dsh/packages/context/tmux-context/tests/tmux-context.spec.ts:1-488`
//!     (step-1 injection, tty-matching command, later-step skip, state change suppression,
//!     refreshIntervalMs throttling, prior-reading resilience, nonzero/malformed/empty-paneId
//!     no-ops, invalid config rejection)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`: pure logic declares zero host capabilities)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums `TmuxContextErrorCode`,
//!     `TmuxContextEvent`)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (pure `std`, zero
//!     process/shell/filesystem/network/env/clock/Cordis I/O; caller executes the shell command
//!     and injects `exit_code`, `stdout`, and `now_ms`)
//!   - `upstream/blood-guide/traps.txt:19-28` (layout pane-tree nesting depth cap
//!     `MAX_LAYOUT_NESTING_DEPTH`, stdout/field byte caps, UTF-8 char-boundary truncation, checked
//!     arithmetic, zero panics on all public APIs)
//!   - `AGENTS.md` §6 (structured five-field errors; raw tmux output, session/window names, and
//!     layouts redacted from `Debug` and error messages)
//! - **Known Differences & Deferred (`docs/tasks/M2-batch18.yaml`)**:
//!   - Live shell/process probing (`ctx.shell`, `process.pid`, `ps`/`tmux`), `Date.now()`, and
//!     Cordis `agent/pre-step` / `sessionProjections` wiring are deferred to the host-wiring batch.

#![forbid(unsafe_code)]

use harness_caps::Cap;

pub mod error;
pub mod parser;
pub mod state;

pub use error::{TmuxContextError, TmuxContextErrorCode, TMUX_CONTEXT_ERROR_CODES};
pub use parser::{
    build_tmux_query_command, parse_tmux_output, render_reading, render_reading_bounded,
    render_state, truncate_utf8_bytes, validate_layout_nesting_depth, TmuxLocation, FIELD_SEP,
    MAX_FIELD_BYTES, MAX_LAYOUT_BYTES, MAX_LAYOUT_NESTING_DEPTH, MAX_STDOUT_BYTES, READING_PREFIX,
    TMUX_FIELDS,
};
pub use state::{
    extract_stable_state, fold_tmux_projection, prepare_tmux_context_step, render_if_changed,
    should_query_tmux, validate_refresh_interval_f64, validate_refresh_interval_u64,
    ResolvedTmuxContextConfig, TmuxContextConfig, TmuxContextEvent, TmuxContextMessage,
    TmuxContextProjectionState, TmuxContextSection, TmuxContextSource, INJECT_SERVICES,
    JS_MAX_SAFE_INTEGER, MAX_PRIOR_TEXT_BYTES, PLUGIN_NAME, PROJECTION_KEY,
    PROJECTION_STATE_VERSION, SOURCE_FORM,
};

/// `harness-tmux-context` pure logic declares zero host capabilities
/// (`AGENTS.md` §4 Invariant #2: deny-by-default).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LAYOUT: &str =
        "d517,270x71,0,0{135x71,0,0,87,134x71,136,0[134x35,136,0,90,134x35,136,36,93]}";

    fn sample_line(window_name: &str, pane_id: &str, layout: &str) -> String {
        [
            "0",
            "1",
            window_name,
            "2",
            pane_id,
            "1",
            "0",
            layout,
        ]
        .join(FIELD_SEP)
    }

    #[test]
    fn declared_caps_is_empty_deny_by_default() {
        assert!(declared_caps().is_empty());
    }

    #[test]
    fn error_codes_closed_roundtrip() {
        let codes = [
            TmuxContextErrorCode::TmuxContextInvalidConfig,
            TmuxContextErrorCode::TmuxContextInvalidInput,
        ];
        assert_eq!(TMUX_CONTEXT_ERROR_CODES.len(), codes.len());
        for (variant, wire) in codes.into_iter().zip(TMUX_CONTEXT_ERROR_CODES.iter()) {
            assert_eq!(variant.as_str(), *wire);
            assert_eq!(variant.to_string(), *wire);
            assert_eq!(TmuxContextErrorCode::parse(wire), Some(variant));
        }
        assert_eq!(TmuxContextErrorCode::parse("UNKNOWN"), None);
    }

    #[test]
    fn query_command_parsing_rendering_and_suppression_match_upstream_spec() {
        // TTY-matching command (tmux-context.spec.ts:242-256)
        let cmd = build_tmux_query_command(4242).expect("cmd");
        assert!(cmd.contains("[ -n \"$TMUX_PANE\" ]"));
        assert!(cmd.contains("ps -o tty= -p 4242"));
        assert!(cmd.contains("#{pane_tty}"));
        assert!(cmd.contains("[ \"$pane_tty\" = \"/dev/$self_tty\" ]"));
        assert!(cmd.contains("tmux display-message -t \"$TMUX_PANE\" -p"));
        assert_eq!(
            build_tmux_query_command(0).err().map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );

        // Exact rendering (tmux-context.spec.ts:214-240)
        let cfg = TmuxContextConfig::default().resolve().expect("cfg");
        let stdout = format!("{}\n", sample_line("node", "%90", SAMPLE_LAYOUT));
        let msg = prepare_tmux_context_step(&cfg, false, false, 1, 1, true, None, 1_000, 0, &stdout)
            .expect("step 1")
            .expect("injected");
        assert_eq!(
            msg.text,
            "tmux location (turn 1):\n\
             session 0, window 1 \"node\", pane 2 %90\n\
             window active=1, pane active=0, layout d517,270x71,0,0{135x71,0,0,87,134x71,136,0[134x35,136,0,90,134x35,136,36,93]}"
        );
        assert_eq!(msg.source.kind, "tmux-context");
        assert_eq!(msg.source.form, "snapshot");
        assert_eq!(msg.source.sections.len(), 1);
        assert_eq!(msg.source.sections[0].name, "tmux-context");

        // Projection fold captures stable state; same state on turn 2 is suppressed (spec.ts:268-291)
        let prev = fold_tmux_projection(
            None,
            &TmuxContextEvent::UserMessage {
                time_ms: 1_000,
                is_tmux_context: true,
                first_text_block: Some(msg.text.clone()),
            },
        )
        .expect("fold");
        assert!(
            prepare_tmux_context_step(&cfg, false, false, 2, 1, true, prev.as_ref(), 2_000, 0, &stdout)
                .expect("turn 2")
                .is_none()
        );

        // Changed pane on turn 3 re-injects
        let moved = format!("{}\n", sample_line("shell", "%12", SAMPLE_LAYOUT));
        let msg3 = prepare_tmux_context_step(
            &cfg,
            false,
            false,
            3,
            1,
            true,
            prev.as_ref(),
            3_000,
            0,
            &moved,
        )
        .expect("turn 3")
        .expect("re-injected");
        assert!(msg3.text.contains("tmux location (turn 3):"));
        assert!(msg3.text.contains("window 1 \"shell\", pane 2 %12"));

        // Later step (step != 1), no shell, aborted, rejected -> None (spec.ts:258-266,352-361,458-471)
        assert!(
            prepare_tmux_context_step(&cfg, false, false, 1, 2, true, None, 1_000, 0, &stdout)
                .expect("step 2")
                .is_none()
        );
        assert!(
            prepare_tmux_context_step(&cfg, false, false, 1, 1, false, None, 1_000, 0, &stdout)
                .expect("no shell")
                .is_none()
        );
        assert!(
            prepare_tmux_context_step(&cfg, false, true, 1, 1, true, None, 1_000, 0, &stdout)
                .expect("aborted")
                .is_none()
        );
        assert!(
            prepare_tmux_context_step(&cfg, true, false, 1, 1, true, None, 1_000, 0, &stdout)
                .expect("rejected")
                .is_none()
        );

        // Positive refresh interval suppresses query inside window and allows past window (spec.ts:293-313)
        let interval_cfg = TmuxContextConfig {
            refresh_interval_ms: Some(10_000),
        }
        .resolve()
        .expect("interval");
        assert!(!should_query_tmux(
            &interval_cfg,
            false,
            false,
            1,
            true,
            prev.as_ref(),
            5_000
        ));
        assert!(should_query_tmux(
            &interval_cfg,
            false,
            false,
            1,
            true,
            prev.as_ref(),
            12_000
        ));

        // Prior non-text or single-line reading resilience (spec.ts:316-349)
        let non_text = fold_tmux_projection(
            None,
            &TmuxContextEvent::UserMessage {
                time_ms: 1_000,
                is_tmux_context: true,
                first_text_block: None,
            },
        )
        .expect("non-text");
        assert!(non_text.is_none());

        let single_line = fold_tmux_projection(
            None,
            &TmuxContextEvent::UserMessage {
                time_ms: 1_000,
                is_tmux_context: true,
                first_text_block: Some("single line, no newline".to_owned()),
            },
        )
        .expect("single-line")
        .expect("state");
        assert_eq!(single_line.state, "");
        assert!(
            prepare_tmux_context_step(
                &cfg,
                false,
                false,
                1,
                1,
                true,
                Some(&single_line),
                2_000,
                0,
                &stdout
            )
            .expect("reinject after single-line")
            .is_some()
        );

        // Nonzero exit, wrong field count, empty paneId -> Ok(None) (spec.ts:363-395)
        assert_eq!(parse_tmux_output(1, &stdout).expect("exit 1"), None);
        assert_eq!(parse_tmux_output(0, "0\\t1\\tnode\n").expect("malformed"), None);
        let empty_pane = format!("{}\n", sample_line("node", "", SAMPLE_LAYOUT));
        assert_eq!(parse_tmux_output(0, &empty_pane).expect("empty pane"), None);
    }

    #[test]
    fn config_nesting_depth_byte_caps_utf8_truncation_and_debug_redaction() {
        // Invalid refresh intervals fail closed (spec.ts:476-487)
        for bad in [-1.0, 1.5, f64::NAN, f64::INFINITY, (JS_MAX_SAFE_INTEGER as f64) + 2.0] {
            assert_eq!(
                TmuxContextConfig::from_raw(Some(bad)).err().map(|e| e.code),
                Some(TmuxContextErrorCode::TmuxContextInvalidConfig)
            );
        }
        assert_eq!(
            validate_refresh_interval_u64(JS_MAX_SAFE_INTEGER + 1)
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidConfig)
        );

        // Layout nesting depth bound & unbalanced delimiter rejection
        let deep_layout = format!(
            "{}pane{}",
            "{".repeat(MAX_LAYOUT_NESTING_DEPTH + 1),
            "}".repeat(MAX_LAYOUT_NESTING_DEPTH + 1)
        );
        assert_eq!(
            validate_layout_nesting_depth(&deep_layout, MAX_LAYOUT_NESTING_DEPTH)
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );
        assert_eq!(
            validate_layout_nesting_depth("{[}]", MAX_LAYOUT_NESTING_DEPTH)
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );
        assert_eq!(
            validate_layout_nesting_depth("{{{", MAX_LAYOUT_NESTING_DEPTH)
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );
        assert_eq!(
            validate_layout_nesting_depth(SAMPLE_LAYOUT, MAX_LAYOUT_NESTING_DEPTH).expect("valid"),
            2
        );

        // Oversized stdout & NUL byte rejected fail-closed
        assert_eq!(
            parse_tmux_output(0, &"a".repeat(MAX_STDOUT_BYTES + 1))
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );
        assert_eq!(
            parse_tmux_output(0, "0\\t1\\tbad\0name\\t2\\t%1\\t1\\t1\\tlayout")
                .err()
                .map(|e| e.code),
            Some(TmuxContextErrorCode::TmuxContextInvalidInput)
        );

        // Non-ASCII window name & UTF-8 char-boundary truncation never panic
        let utf8_line = sample_line("开发\"终端\\窗口", "%9", SAMPLE_LAYOUT);
        let loc = parse_tmux_output(0, &utf8_line)
            .expect("utf8 parse")
            .expect("loc");
        let rendered = render_reading(&loc, 1);
        assert!(rendered.contains("\"开发\\\"终端\\\\窗口\""));
        assert_eq!(truncate_utf8_bytes("中文终端", 0), "");
        assert_eq!(truncate_utf8_bytes("中文终端", 4), "中");
        assert_eq!(truncate_utf8_bytes("中文终端", 6), "中文");
        assert_eq!(render_reading_bounded(&loc, 1, 0), "");
        assert!(render_reading_bounded(&loc, 1, 25).len() <= 25);

        // Extreme timestamp arithmetic never overflows
        let prev = TmuxContextProjectionState {
            state: "SECRET_TMUX_STATE".to_owned(),
            time_ms: i64::MIN,
        };
        let cfg = TmuxContextConfig {
            refresh_interval_ms: Some(1_000),
        }
        .resolve()
        .expect("cfg");
        assert!(should_query_tmux(&cfg, false, false, 1, true, Some(&prev), i64::MAX));

        // Manual Debug redacts tmux names, layouts, and rendered text
        let secret_line = sample_line("SECRET_WIN_NAME", "%SECRET_PANE", "SECRET_LAYOUT");
        let secret_loc = parse_tmux_output(0, &secret_line)
            .expect("ok")
            .expect("loc");
        let loc_dbg = format!("{secret_loc:?}");
        assert!(!loc_dbg.contains("SECRET_WIN_NAME"));
        assert!(!loc_dbg.contains("SECRET_PANE"));
        assert!(!loc_dbg.contains("SECRET_LAYOUT"));

        assert!(!format!("{prev:?}").contains("SECRET_TMUX_STATE"));

        let msg = render_if_changed(&secret_loc, 1, None).expect("msg");
        let msg_dbg = format!("{msg:?}");
        assert!(!msg_dbg.contains("SECRET_WIN_NAME"));
        assert!(!msg_dbg.contains("SECRET_LAYOUT"));

        // Single-pane flat layout and multi-line stdout (only first line parsed)
        let flat_stdout = format!("{}\nignored trailing line\n", sample_line("vim\t\x07", "%1", "bb62,159x48,0,0,0"));
        let flat = parse_tmux_output(0, &flat_stdout)
            .expect("flat parse")
            .expect("loc");
        assert_eq!(flat.window_layout, "bb62,159x48,0,0,0");
        assert!(render_state(&flat).contains("\"vim\\t\\u0007\""));
    }
}
