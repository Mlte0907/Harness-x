//! Tag-safe JSON serialization for the model-visible `<referenced-sessions>` envelope and
//! transcript headers.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/context/session-reference/src/serialization.ts:1-12`
//!     (`stringifyTagSafeJson`)
//!   - `upstream/dsh/packages/context/session-reference/src/projection.ts:81-91`
//!     (`ReferencedSessionData` wire key order)
//!   - `upstream/dsh/packages/context/session-reference/src/spill.ts:53-71`
//!     (omission notice JSON shape & 2-space pretty transcript header JSON)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - Reuses `harness_types::json_escape` (M2-batch20 Advisory A2: avoid inventing new JSON
//!     encoders/parsers)
//!   - Escapes every literal `<` to `\u003c` so untrusted session text can never break out of
//!     `<referenced-sessions>…</referenced-sessions>`

use harness_types::json_escape;

use crate::spill::{FullSnapshotStatus, ReferenceOmissionNotice};
use crate::types::ReferencedSessionData;

/// Replace every literal `<` in already-valid JSON with `\u003c` (`serialization.ts:11`).
///
/// The parsed JSON value is unchanged and the output contains no literal `<`.
pub fn escape_tag_safe_json(json: &str) -> String {
    json.replace('<', "\\u003c")
}

/// Serialize one string as a tag-safe JSON string (`serialization.ts:8-12`).
pub fn serialize_tag_safe_json_string(value: &str) -> String {
    escape_tag_safe_json(&json_escape(value))
}

/// Serialize one [`ReferencedSessionData`] object as compact tag-safe JSON
/// (`projection.ts:81-91`, `serialization.ts:8-12`).
pub fn serialize_referenced_session_data_tag_safe(data: &ReferencedSessionData) -> String {
    let mut out = String::new();
    write_referenced_session_data(data, &mut out);
    escape_tag_safe_json(&out)
}

/// Exact tag-safe JSON byte length of a single conversation item `{"role":...,"text":...}`.
pub(crate) fn conversation_item_tag_safe_bytes(role: &str, text: &str) -> usize {
    let mut item = String::new();
    item.push_str("{\"role\":");
    item.push_str(&json_escape(role));
    item.push_str(",\"text\":");
    item.push_str(&json_escape(text));
    item.push('}');
    escape_tag_safe_json(&item).len()
}

/// Serialize a list of [`ReferencedSessionData`] objects as a compact tag-safe JSON array
/// (`index.ts:405`).
pub fn serialize_referenced_sessions_tag_safe(items: &[ReferencedSessionData]) -> String {
    let mut out = String::new();
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_referenced_session_data(item, &mut out);
    }
    out.push(']');
    escape_tag_safe_json(&out)
}

/// Serialize a list of [`ReferenceOmissionNotice`] objects as a compact tag-safe JSON array
/// (`index.ts:325`, `spill.ts:53-61`).
pub fn serialize_omission_notices_tag_safe(notices: &[ReferenceOmissionNotice]) -> String {
    let mut out = String::new();
    out.push('[');
    for (idx, notice) in notices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_omission_notice(notice, &mut out);
    }
    out.push(']');
    escape_tag_safe_json(&out)
}

/// Serialize the 2-space pretty-printed capture metadata header used in full spill transcripts
/// (`spill.ts:71`).
pub fn serialize_transcript_header_pretty(
    data: &ReferencedSessionData,
    captured_format_version: u32,
) -> String {
    let cwd = match &data.cwd {
        Some(path) => json_escape(path),
        None => "null".to_owned(),
    };
    let seq = match data.captured_through_seq {
        Some(n) => n.to_string(),
        None => "null".to_owned(),
    };
    format!(
        "{{\n  \"sessionId\": {},\n  \"label\": {},\n  \"cwd\": {},\n  \"capturedThroughSeq\": {},\n  \"capturedFormatVersion\": {}\n}}",
        json_escape(&data.session_id),
        json_escape(&data.label),
        cwd,
        seq,
        captured_format_version,
    )
}

fn write_referenced_session_data(data: &ReferencedSessionData, out: &mut String) {
    out.push_str("{\"sessionId\":");
    out.push_str(&json_escape(&data.session_id));
    out.push_str(",\"label\":");
    out.push_str(&json_escape(&data.label));
    out.push_str(",\"cwd\":");
    match &data.cwd {
        Some(cwd) => out.push_str(&json_escape(cwd)),
        None => out.push_str("null"),
    }
    out.push_str(",\"capturedThroughSeq\":");
    match data.captured_through_seq {
        Some(seq) => out.push_str(&seq.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"conversation\":[");
    for (idx, item) in data.conversation.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"role\":");
        out.push_str(&json_escape(item.role.as_str()));
        out.push_str(",\"text\":");
        out.push_str(&json_escape(&item.text));
        out.push('}');
    }
    out.push_str("]}");
}

fn write_omission_notice(notice: &ReferenceOmissionNotice, out: &mut String) {
    out.push_str("{\"sessionId\":");
    out.push_str(&json_escape(&notice.session_id));
    out.push_str(",\"capturedThroughSeq\":");
    match notice.captured_through_seq {
        Some(seq) => out.push_str(&seq.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"omittedMessages\":");
    out.push_str(&notice.omitted_messages.to_string());
    out.push_str(",\"omittedBytes\":");
    out.push_str(&notice.omitted_bytes.to_string());
    out.push_str(",\"fullSnapshot\":");
    match &notice.full_snapshot {
        FullSnapshotStatus::Saved(spill_ref) => {
            out.push_str("{\"status\":\"saved\",\"locator\":");
            out.push_str(&json_escape(&spill_ref.locator));
            out.push_str(",\"bytes\":");
            out.push_str(&spill_ref.bytes.to_string());
            out.push_str(",\"retrievalHint\":");
            out.push_str(&json_escape(&spill_ref.retrieval_hint));
            out.push('}');
        }
        FullSnapshotStatus::Unavailable { reason } => {
            out.push_str("{\"status\":\"unavailable\",\"reason\":");
            out.push_str(&json_escape(reason.as_str()));
            out.push('}');
        }
    }
    out.push('}');
}
