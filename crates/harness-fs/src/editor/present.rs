//! Pending-call card presentation for `str_replace_editor` (`present_editor_call`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:383-430`
//!     (`presentEditorCall`: `view` generic read card, `create` diff card, `str_replace`
//!     diff card, `insert` generic edit card with `line: Math.max(1, insert_line + 1)`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enum [`EditorCallView`] separating
//!     `Generic` and `Diff` cards so mismatched fields are unrepresentable)

use crate::editor::core::{EditorCommand, NullableArg};

/// Target location entry attached to an [`EditorCallView`]
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:397,404,415,421-426`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorLocation {
    pub path: String,
    pub line: Option<usize>,
}

/// Diff preview entry attached to `create` / `str_replace` call cards
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:403,410-414`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorCallDiff {
    pub path: String,
    pub old_text: Option<String>,
    pub new_text: String,
}

/// Closed discriminated call-card preview returned by [`present_editor_call`]
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:391-429`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorCallView {
    /// Generic read/edit card (`card: "generic"`, `kind: "read" | "edit"`).
    Generic {
        card: &'static str,
        title: String,
        kind: &'static str,
        locations: Vec<EditorLocation>,
    },
    /// Diff preview card (`card: "diff"`).
    Diff {
        card: &'static str,
        title: String,
        diffs: Vec<EditorCallDiff>,
        locations: Vec<EditorLocation>,
    },
}

/// Arguments passed to [`present_editor_call`] and `execute_editor`
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:383-390,438-484`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorArgs {
    pub command: EditorCommand,
    pub path: String,
    pub file_text: NullableArg<String>,
    pub insert_line: NullableArg<i64>,
    pub new_str: NullableArg<String>,
    pub old_str: NullableArg<String>,
    pub view_range: NullableArg<Vec<i64>>,
}

impl EditorArgs {
    /// Construct minimal arguments for `command` and `path` with all optional fields omitted.
    pub fn new(command: EditorCommand, path: impl Into<String>) -> Self {
        Self {
            command,
            path: path.into(),
            file_text: NullableArg::Omitted,
            insert_line: NullableArg::Omitted,
            new_str: NullableArg::Omitted,
            old_str: NullableArg::Omitted,
            view_range: NullableArg::Omitted,
        }
    }
}

/// Render the pending-call card for one `str_replace_editor` invocation
/// (`upstream/dsh/packages/fs/tool-str-replace-editor/src/index.ts:383-430`).
pub fn present_editor_call(args: &EditorArgs) -> EditorCallView {
    match args.command {
        EditorCommand::View => EditorCallView::Generic {
            card: "generic",
            title: format!("view {}", args.path),
            kind: "read",
            locations: vec![EditorLocation {
                path: args.path.clone(),
                line: None,
            }],
        },
        EditorCommand::Create => EditorCallView::Diff {
            card: "diff",
            title: format!("create {}", args.path),
            diffs: vec![EditorCallDiff {
                path: args.path.clone(),
                old_text: None,
                new_text: args.file_text.as_deref_str().unwrap_or("").to_owned(),
            }],
            locations: vec![EditorLocation {
                path: args.path.clone(),
                line: None,
            }],
        },
        EditorCommand::StrReplace => EditorCallView::Diff {
            card: "diff",
            title: format!("str_replace {}", args.path),
            diffs: vec![EditorCallDiff {
                path: args.path.clone(),
                old_text: args.old_str.as_deref_str().map(str::to_owned),
                new_text: args.new_str.as_deref_str().unwrap_or("").to_owned(),
            }],
            locations: vec![EditorLocation {
                path: args.path.clone(),
                line: None,
            }],
        },
        EditorCommand::Insert => {
            let line = args.insert_line.as_option().map(|&n| {
                let shifted = n.saturating_add(1).max(1);
                usize::try_from(shifted).unwrap_or(usize::MAX)
            });
            EditorCallView::Generic {
                card: "generic",
                title: format!("insert {}", args.path),
                kind: "edit",
                locations: vec![EditorLocation {
                    path: args.path.clone(),
                    line,
                }],
            }
        }
    }
}
