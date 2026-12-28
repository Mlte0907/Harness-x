//! `harness-settings-form` — Pure-`std` settings volatile form schema projection,
//! `plainConfig` unwrapping, `projectForm`, `isVolatilePath`, legacy `settings.yaml`
//! section mapping, descriptor revision tracking, and write/mutate decisions.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/settings/settings/src/schema.ts:6-79`
//!     (`plainConfig`, `plainSchema`, `volatileForm`, `isExpression`,
//!     `projectForm`, `isVolatilePath`)
//!   - `upstream/dsh/packages/settings/settings/src/redact.ts:16-116`
//!     (`SchemaNode`, `RedactedSecret`, `RedactedValue`, `redactSecrets`)
//!   - `upstream/dsh/packages/settings/settings/src/types.ts:10-77`
//!     (`SettingsSecretView`, `SettingsNamespaceView`, `SettingsPathOpView`,
//!     `SettingsDescribeValue`, `settings/document-updated`)
//!   - `upstream/dsh/packages/settings/settings/src/index.ts:46-257,297-425`
//!     (`SettingsConflictError`, `applyPathOp`, `cloneJsonShaped`, `mergeLayers`,
//!     `member`, `LEGACY_SECTION_ENTRIES`, `importLegacyDocument` projection,
//!     `describe` revision tracking, `update`, `replace`, `mutate`, `write`,
//!     `validatePaths`, `strip`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:27-30` & `AGENTS.md` §4 Invariant #2
//!     (`declared_caps() -> vec![]`)
//!   - `upstream/blood-guide/effects.txt:5-23` & Invariant #3 (pure `std`, zero
//!     direct FS/Net/Process/Env/Clock IO; platform, schemas, raw configs, and
//!     revision snapshots are caller-injected)
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for error codes, schema
//!     types, platforms, path ops, unset decisions, and write operations)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 depth/node/count/byte limits,
//!     checked revision arithmetic, zero panics on public APIs, structured five-field
//!     [`SettingsFormError`] per `AGENTS.md` §6; setting values and secrets never
//!     enter `Debug` or error diagnostics — lengths/counts only)
//! - **Known differences** (`docs/tasks/M2-batch33.yaml`):
//!   - Cordis `SettingsForms` service class, `configEditor`/`profileContext` wiring,
//!     and `settings.yaml` rename/read filesystem IO are deferred to the host batch;
//!     existing `harness-settings` is untouched.
//!   - `RevisionTracker::describe` fails closed on `u64::MAX` revision overflow
//!     instead of losing precision as JS `number` does above `2^53 - 1`.

#![forbid(unsafe_code)]

use std::fmt;

use harness_caps::Cap;
use harness_types::{ErrorCode, HarnessError};

pub mod legacy;
pub mod revision;
pub mod schema;
pub mod write;

pub use legacy::{
    legacy_section_target, plan_legacy_import, LegacyImportEntry, LegacyImportPlan, LegacyPlatform,
    LegacySectionDecision, LEGACY_SECTION_SHELL, LEGACY_SECTION_UI_DEVELOPER_TOOLS,
    LEGACY_SECTION_UI_ONBOARDING, MAX_LEGACY_SECTIONS, TARGET_BASH_SANDBOX, TARGET_PWSH_SANDBOX,
    TARGET_UI_SETTINGS, TARGET_UI_SETTINGS_GENERAL,
};
pub use revision::{
    DescribeDecision, DescribeEntryInput, DescribedEntryRevision, DocumentUpdatedEvent,
    NamespaceRevisionState, RevisionTracker, EVENT_DOCUMENT_UPDATED, MAX_NAMESPACES,
};
pub use schema::{
    clone_json_shaped, clone_json_shaped_root, is_js_expr, is_volatile_path, plain_config,
    plain_schema, project_form, redact_form_secrets, volatile_form, FormSchemaMeta, FormSchemaNode,
    FormSchemaType, FormValue, RedactedFormValue, MAX_KEY_BYTES, MAX_PATH_DEPTH, MAX_SCHEMA_DEPTH,
    MAX_SCHEMA_NODES, MAX_STRING_BYTES, MAX_VALUE_DEPTH, MAX_VALUE_NODES,
};
pub use write::{
    apply_path_op, member, merge_form_layers, plan_mutate, plan_replace, plan_update, plan_write,
    resolve_mutate_unset_decision, strip_volatile, validate_volatile_paths, MutateUnsetDecision,
    SettingsConflict, SettingsDescribeValue, SettingsNamespaceView, SettingsPathOpView,
    SettingsSecretView, WriteEntryContext, WriteOperation, MAX_OPS_PER_MUTATE,
    SETTINGS_APPLIES_LIVE, SETTINGS_CONFLICT_CODE,
};

/// Zero host capabilities: pure logic declares none (Invariant #2).
pub fn declared_caps() -> Vec<Cap> {
    Vec::new()
}

/// Closed machine-routable error code enum for `harness-settings-form`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SettingsFormErrorCode {
    /// Entry or schema is missing (`No configurable plugin entry`, `index.ts:382`).
    EntryNotConfigurable,
    /// Schema exposes no `meta.volatile` fields (`index.ts:384`).
    NoVolatileFields,
    /// Path or written leaf is not under a `meta.volatile` node (`index.ts:386,405`).
    NonVolatilePath,
    /// Entry disappeared before edit execution (`index.ts:390`).
    EntryNoLongerConfigurable,
    /// Stale `expectedRevision` refused (`SETTINGS_CONFLICT`, `index.ts:48,392`).
    SettingsConflict,
    /// Root settings value is not a plain object (`index.ts:107,134`).
    InvalidRoot,
    /// Value is not JSON-shaped (non-finite float, volatile wrapper, or undefined array slot).
    InvalidJsonShape,
    /// Array path segment is not a canonical in-range index (`index.ts:92-93`).
    ArrayIndexOutOfRange,
    /// Namespace or entry id is empty or invalid.
    InvalidNamespace,
    /// Revision counter reached `u64::MAX` and cannot be incremented safely.
    RevisionOverflow,
    /// String or key input exceeded a Bar v2 byte cap.
    InputTooLarge,
    /// Recursion depth, node count, path depth, or collection count exceeded a Bar v2 cap.
    LimitExceeded,
}

impl SettingsFormErrorCode {
    /// Stable uppercase wire string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EntryNotConfigurable => "ENTRY_NOT_CONFIGURABLE",
            Self::NoVolatileFields => "NO_VOLATILE_FIELDS",
            Self::NonVolatilePath => "NON_VOLATILE_PATH",
            Self::EntryNoLongerConfigurable => "ENTRY_NO_LONGER_CONFIGURABLE",
            Self::SettingsConflict => SETTINGS_CONFLICT_CODE,
            Self::InvalidRoot => "INVALID_ROOT",
            Self::InvalidJsonShape => "INVALID_JSON_SHAPE",
            Self::ArrayIndexOutOfRange => "ARRAY_INDEX_OUT_OF_RANGE",
            Self::InvalidNamespace => "INVALID_NAMESPACE",
            Self::RevisionOverflow => "REVISION_OVERFLOW",
            Self::InputTooLarge => "INPUT_TOO_LARGE",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    const fn harness_error_code(self) -> ErrorCode {
        match self {
            Self::EntryNotConfigurable => ErrorCode::NotFound,
            Self::EntryNoLongerConfigurable | Self::SettingsConflict | Self::RevisionOverflow => {
                ErrorCode::InvalidState
            }
            Self::InvalidNamespace => ErrorCode::InvalidId,
            Self::NoVolatileFields
            | Self::NonVolatilePath
            | Self::InvalidRoot
            | Self::InvalidJsonShape
            | Self::ArrayIndexOutOfRange
            | Self::InputTooLarge
            | Self::LimitExceeded => ErrorCode::InvalidInput,
        }
    }

    const fn fix_hint(self) -> &'static str {
        match self {
            Self::EntryNotConfigurable => {
                "target an active plugin entry that declares a Config schema"
            }
            Self::NoVolatileFields => "declare meta.volatile on at least one editable schema field",
            Self::NonVolatilePath => "edit only paths beneath a declared meta.volatile schema node",
            Self::EntryNoLongerConfigurable => "re-read describe() before retrying the edit",
            Self::SettingsConflict => {
                "re-read the namespace descriptor and retry with its latest revision"
            }
            Self::InvalidRoot => "supply a plain JSON object at the settings root",
            Self::InvalidJsonShape => {
                "supply finite JSON values without volatile wrappers or undefined array elements"
            }
            Self::ArrayIndexOutOfRange => {
                "use a canonical non-negative integer index within the array bounds"
            }
            Self::InvalidNamespace => "supply a non-empty bounded namespace/entry identifier",
            Self::RevisionOverflow => "reset or recreate the revision tracker before overflowing",
            Self::InputTooLarge => "bound input byte length within the documented Bar v2 cap",
            Self::LimitExceeded => "stay within the documented Bar v2 depth/node/count cap",
        }
    }
}

impl fmt::Display for SettingsFormErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured five-field error (`AGENTS.md` §6) returned by `harness-settings-form`.
///
/// Never embeds raw setting values, defaults, or secret payloads.
#[derive(Clone, PartialEq, Eq)]
pub struct SettingsFormError {
    /// Machine-routable failure class.
    pub code: SettingsFormErrorCode,
    /// Expected precondition.
    pub expected: String,
    /// Observed redacted failure summary (lengths/counts/revisions only).
    pub found: String,
    /// Module/function and DSH source provenance location.
    pub location: &'static str,
    /// Actionable fix hint.
    pub fix_hint: &'static str,
    /// Structured conflict details when `code == SettingsFormErrorCode::SettingsConflict`.
    pub conflict: Option<SettingsConflict>,
}

impl SettingsFormError {
    pub(crate) fn new(
        code: SettingsFormErrorCode,
        expected: impl Into<String>,
        found: impl Into<String>,
        location: &'static str,
    ) -> Self {
        Self {
            code,
            expected: expected.into(),
            found: found.into(),
            location,
            fix_hint: code.fix_hint(),
            conflict: None,
        }
    }

    pub(crate) fn limit_exceeded(
        what: &str,
        found: usize,
        cap: usize,
        location: &'static str,
    ) -> Self {
        Self::new(
            SettingsFormErrorCode::LimitExceeded,
            format!("{what} <= {cap}"),
            format!("{what}={found}"),
            location,
        )
    }

    pub(crate) fn conflict(
        ns: &str,
        expected: u64,
        actual: u64,
        location: &'static str,
    ) -> Self {
        Self {
            code: SettingsFormErrorCode::SettingsConflict,
            expected: format!("revision={expected}"),
            found: format!("{SETTINGS_CONFLICT_CODE}: expected={expected} actual={actual}"),
            location,
            fix_hint: SettingsFormErrorCode::SettingsConflict.fix_hint(),
            conflict: Some(SettingsConflict {
                code: SETTINGS_CONFLICT_CODE,
                ns: ns.to_owned(),
                expected,
                actual,
            }),
        }
    }

    /// Convert into a workspace-standard five-field [`HarnessError`].
    pub fn into_harness_error(self) -> HarnessError {
        HarnessError::new(
            self.code.harness_error_code(),
            self.expected,
            self.found,
            self.location,
            self.fix_hint,
        )
    }
}

impl fmt::Debug for SettingsFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SettingsFormError")
            .field("code", &self.code)
            .field("expected", &self.expected)
            .field("found", &self.found)
            .field("location", &self.location)
            .field("conflict", &self.conflict)
            .finish()
    }
}

impl fmt::Display for SettingsFormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] at {}: expected {}, found {} (hint: {})",
            self.code, self.location, self.expected, self.found, self.fix_hint
        )
    }
}

impl std::error::Error for SettingsFormError {}

impl From<SettingsFormError> for HarnessError {
    fn from(value: SettingsFormError) -> Self {
        value.into_harness_error()
    }
}

pub(crate) fn check_bytes(
    field: &str,
    len: usize,
    cap: usize,
    location: &'static str,
) -> Result<(), SettingsFormError> {
    if len > cap {
        return Err(SettingsFormError::new(
            SettingsFormErrorCode::InputTooLarge,
            format!("{field} byte length <= {cap}"),
            format!("{field}_bytes={len}"),
            location,
        ));
    }
    Ok(())
}

pub(crate) fn check_count(
    what: &str,
    count: usize,
    cap: usize,
    location: &'static str,
) -> Result<(), SettingsFormError> {
    if count > cap {
        return Err(SettingsFormError::limit_exceeded(what, count, cap, location));
    }
    Ok(())
}

pub(crate) fn checked_inc(
    current: usize,
    cap: usize,
    what: &str,
    location: &'static str,
) -> Result<usize, SettingsFormError> {
    let next = current
        .checked_add(1)
        .ok_or_else(|| SettingsFormError::limit_exceeded(what, usize::MAX, cap, location))?;
    if next > cap {
        return Err(SettingsFormError::limit_exceeded(what, next, cap, location));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use harness_types::JsonValue;

    use super::*;

    fn sample_plugin_schema() -> FormSchemaNode {
        FormSchemaNode::object([
            ("staticHost", FormSchemaNode::string()),
            (
                "liveText",
                FormSchemaNode::string()
                    .volatile()
                    .with_default(FormValue::String("hello".to_owned())),
            ),
            (
                "apiKey",
                FormSchemaNode::string()
                    .volatile()
                    .secret()
                    .with_default(FormValue::String("sk-secret-default".to_owned()))
                    .with_required(true),
            ),
            (
                "nested",
                FormSchemaNode::object([
                    ("fixed", FormSchemaNode::boolean()),
                    ("items", FormSchemaNode::array(FormSchemaNode::string()).volatile()),
                    (
                        "bundle",
                        FormSchemaNode::object([
                            ("token", FormSchemaNode::string().secret()),
                            ("label", FormSchemaNode::string()),
                        ])
                        .volatile()
                        .with_default(FormValue::object([
                            ("token", FormValue::String("sk-nested-default".to_owned())),
                            ("label", FormValue::String("public".to_owned())),
                        ])),
                    ),
                ]),
            ),
        ])
    }

    #[test]
    fn declared_caps_and_constants_match_upstream() {
        assert!(declared_caps().is_empty());
        assert_eq!(EVENT_DOCUMENT_UPDATED, "settings/document-updated");
        assert_eq!(SETTINGS_APPLIES_LIVE, "live");
        assert_eq!(SETTINGS_CONFLICT_CODE, "SETTINGS_CONFLICT");
    }

    #[test]
    fn plain_schema_and_volatile_form_projection() {
        let schema = sample_plugin_schema();
        let form = volatile_form(&schema).unwrap().expect("has volatile fields");

        assert!(!form.dict.contains_key("staticHost"));
        assert!(form.dict.contains_key("liveText"));
        assert!(form.dict.contains_key("apiKey"));

        // plain_schema strips volatile flag, strips secret default+required
        let live_text = &form.dict["liveText"];
        assert!(!live_text.meta.volatile);
        assert_eq!(
            live_text.meta.default,
            Some(FormValue::String("hello".to_owned()))
        );

        let api_key = &form.dict["apiKey"];
        assert!(!api_key.meta.volatile);
        assert!(api_key.meta.is_secret());
        assert_eq!(api_key.meta.default, None);
        assert_eq!(api_key.meta.required, None);

        // Non-secret object default has nested secret field redacted
        let nested = &form.dict["nested"];
        assert!(!nested.dict.contains_key("fixed"));
        let bundle = &nested.dict["bundle"];
        assert!(!bundle.meta.volatile);
        assert_eq!(
            bundle.meta.default,
            Some(FormValue::object([(
                "label",
                FormValue::String("public".to_owned())
            )]))
        );
        // Debug never exposes secret default strings
        assert!(!format!("{schema:?}").contains("sk-secret-default"));
        assert!(!format!("{form:?}").contains("sk-nested-default"));

        // Non-object non-volatile and object without volatile fields yield None
        assert_eq!(volatile_form(&FormSchemaNode::string()).unwrap(), None);
        assert_eq!(
            volatile_form(&FormSchemaNode::object([(
                "onlyFixed",
                FormSchemaNode::number()
            )]))
            .unwrap(),
            None
        );

        // Root volatile returns entire plain schema
        let root_vol = FormSchemaNode::string().volatile();
        let projected_root = volatile_form(&root_vol).unwrap().unwrap();
        assert!(!projected_root.meta.volatile);
    }

    #[test]
    fn project_form_is_volatile_path_and_plain_config() {
        let schema = sample_plugin_schema();
        let form = volatile_form(&schema).unwrap().unwrap();

        // project_form keeps declared fields, drops undeclared/absent, preserves __jsExpr
        let raw = FormValue::object([
            ("staticHost", FormValue::String("localhost".to_owned())),
            ("liveText", FormValue::String("hi".to_owned())),
            ("nested", FormValue::js_expr("env.NESTED")),
        ]);
        let projected = project_form(&form, &raw).unwrap();
        assert_eq!(
            projected,
            FormValue::object([
                ("liveText", FormValue::String("hi".to_owned())),
                ("nested", FormValue::js_expr("env.NESTED")),
            ])
        );

        // Non-object value passes through untouched
        assert_eq!(
            project_form(&form, &FormValue::Null).unwrap(),
            FormValue::Null
        );

        // is_volatile_path
        assert!(!is_volatile_path(&schema, &[] as &[&str]).unwrap());
        assert!(!is_volatile_path(&schema, &["staticHost"]).unwrap());
        assert!(is_volatile_path(&schema, &["liveText"]).unwrap());
        assert!(is_volatile_path(&schema, &["liveText", "deep", "child"]).unwrap());
        assert!(!is_volatile_path(&schema, &["nested"]).unwrap());
        assert!(!is_volatile_path(&schema, &["nested", "fixed"]).unwrap());
        assert!(is_volatile_path(&schema, &["nested", "items"]).unwrap());
        assert!(is_volatile_path(&schema, &["nested", "bundle", "token"]).unwrap());
        assert!(!is_volatile_path(&schema, &["missing"]).unwrap());
        assert!(is_volatile_path(&FormSchemaNode::string().volatile(), &[] as &[&str]).unwrap());

        // plain_config unwraps nested Volatile wrappers in arrays and objects
        let wrapped = FormValue::volatile(FormValue::object([
            (
                "arr",
                FormValue::Array(vec![
                    FormValue::volatile(FormValue::String("SECRET_VAL".to_owned())),
                    FormValue::Int(42),
                ]),
            ),
            ("scalar", FormValue::Bool(true)),
        ]));
        assert!(!format!("{wrapped:?}").contains("SECRET_VAL"));
        let plain = plain_config(&wrapped).unwrap();
        assert_eq!(
            plain,
            FormValue::object([
                (
                    "arr",
                    FormValue::Array(vec![
                        FormValue::String("SECRET_VAL".to_owned()),
                        FormValue::Int(42),
                    ])
                ),
                ("scalar", FormValue::Bool(true)),
            ])
        );

        // Depth limit on volatile nesting
        let mut deep = FormValue::Int(1);
        for _ in 0..=MAX_VALUE_DEPTH {
            deep = FormValue::volatile(deep);
        }
        assert_eq!(
            plain_config(&deep).unwrap_err().code,
            SettingsFormErrorCode::LimitExceeded
        );
    }

    #[test]
    fn legacy_section_mapping_and_import_plan() {
        assert_eq!(
            legacy_section_target("ui-developer-tools", LegacyPlatform::NonWin32).unwrap(),
            "ui-settings"
        );
        assert_eq!(
            legacy_section_target("ui-onboarding", LegacyPlatform::Win32).unwrap(),
            "ui-settings-general"
        );
        assert_eq!(
            legacy_section_target("shell", LegacyPlatform::Win32).unwrap(),
            "pwsh-sandbox"
        );
        assert_eq!(
            legacy_section_target("shell", LegacyPlatform::NonWin32).unwrap(),
            "bash-sandbox"
        );
        assert_eq!(
            legacy_section_target("custom-中文", LegacyPlatform::from_platform_str("linux"))
                .unwrap(),
            "custom-中文"
        );
        assert_eq!(
            LegacyPlatform::from_platform_str("win32"),
            LegacyPlatform::Win32
        );

        let mut sections = BTreeMap::new();
        sections.insert(
            "shell".to_owned(),
            FormValue::object([("timeout", FormValue::Int(30))]),
        );
        sections.insert("bad-section".to_owned(), FormValue::Bool(false));
        let plan = plan_legacy_import(Some(&sections), LegacyPlatform::Win32).unwrap();
        assert_eq!(plan.entries.len(), 2);
        assert_eq!(plan.entries[0].source_section, "bad-section");
        assert_eq!(
            plan.entries[0].decision,
            LegacySectionDecision::SkipInvalid(SettingsFormErrorCode::InvalidRoot)
        );
        assert_eq!(plan.entries[1].source_section, "shell");
        assert_eq!(plan.entries[1].target_ns, "pwsh-sandbox");
        assert!(matches!(
            plan.entries[1].decision,
            LegacySectionDecision::ApplyUpdate(_)
        ));
    }

    #[test]
    fn revision_tracker_transitions_disappearance_and_overflow() {
        let mut tracker = RevisionTracker::new();
        let d1 = tracker
            .describe(&[DescribeEntryInput::new("e1", "llm-deepseek", "{\"a\":1}")])
            .unwrap();
        assert_eq!(d1.descriptors.len(), 1);
        assert_eq!(d1.descriptors[0].revision, 0);
        assert!(d1.descriptors[0].auto_generate);
        assert_eq!(
            d1.events,
            vec![DocumentUpdatedEvent {
                ns: "llm-deepseek".to_owned(),
                revision: 0
            }]
        );

        // Same raw and same autoGenerate -> no increment, no event
        let d2 = tracker
            .describe(&[DescribeEntryInput::new("e1", "llm-deepseek", "{\"a\":1}")])
            .unwrap();
        assert_eq!(d2.descriptors[0].revision, 0);
        assert!(d2.events.is_empty());

        // Only autoGenerate flips -> same revision, emits once
        let d3 = tracker
            .describe(&[
                DescribeEntryInput::new("e1", "llm-deepseek", "{\"a\":1}")
                    .with_auto_generate(false),
            ])
            .unwrap();
        assert_eq!(d3.descriptors[0].revision, 0);
        assert!(!d3.descriptors[0].auto_generate);
        assert_eq!(d3.events.len(), 1);

        // Raw changes -> revision + 1, emits
        let d4 = tracker
            .describe(&[
                DescribeEntryInput::new("e1", "llm-deepseek", "{\"a\":2}")
                    .with_auto_generate(false),
            ])
            .unwrap();
        assert_eq!(d4.descriptors[0].revision, 1);
        assert_eq!(d4.events[0].revision, 1);

        // Disappears -> raw cleared, revision + 1, emits ONCE
        let d5 = tracker.describe(&[]).unwrap();
        assert!(d5.descriptors.is_empty());
        assert_eq!(
            d5.events,
            vec![DocumentUpdatedEvent {
                ns: "llm-deepseek".to_owned(),
                revision: 2
            }]
        );
        assert_eq!(tracker.get("e1").unwrap().raw, None);

        // Still absent on next describe -> no increment, no event
        let d6 = tracker.describe(&[]).unwrap();
        assert!(d6.events.is_empty());
        assert_eq!(tracker.get("e1").unwrap().revision, 2);

        // Re-appears -> raw changed from None to Some -> revision + 1
        let d7 = tracker
            .describe(&[DescribeEntryInput::new("e1", "llm-deepseek", "{\"a\":2}")])
            .unwrap();
        assert_eq!(d7.descriptors[0].revision, 3);
        assert_eq!(d7.events[0].revision, 3);

        // Overflow at u64::MAX fails closed without mutating tracker
        tracker
            .seed_entry(
                "overflow-entry",
                NamespaceRevisionState {
                    raw: Some("r1".to_owned()),
                    revision: u64::MAX,
                    ns: "ns-max".to_owned(),
                    auto_generate: true,
                },
            )
            .unwrap();
        let err = tracker
            .describe(&[DescribeEntryInput::new("overflow-entry", "ns-max", "r2")])
            .unwrap_err();
        assert_eq!(err.code, SettingsFormErrorCode::RevisionOverflow);
        assert_eq!(tracker.get("overflow-entry").unwrap().revision, u64::MAX);
    }

    #[test]
    fn write_update_replace_mutate_and_preconditions() {
        let schema = sample_plugin_schema();
        let raw = FormValue::object([
            ("staticHost", FormValue::String("keep-me".to_owned())),
            ("liveText", FormValue::String("user-val".to_owned())),
            ("apiKey", FormValue::String("sk-keep-secret".to_owned())),
            (
                "nested",
                FormValue::object([
                    ("fixed", FormValue::Bool(true)),
                    (
                        "items",
                        FormValue::Array(vec![
                            FormValue::String("a".to_owned()),
                            FormValue::String("b".to_owned()),
                        ]),
                    ),
                ]),
            ),
        ]);
        let inherited = FormValue::object([
            ("staticHost", FormValue::String("base-host".to_owned())),
            ("liveText", FormValue::String("base-val".to_owned())),
        ]);
        let ctx = WriteEntryContext {
            ns: "my-plugin".to_owned(),
            schema: Some(schema.clone()),
            current_revision: Some(4),
            raw: raw.clone(),
            inherited: inherited.clone(),
        };

        // 1. Update merges patch over current volatile while preserving non-volatile staticHost & nested.fixed
        let updated = plan_update(
            &ctx,
            FormValue::object([("liveText", FormValue::String("patched".to_owned()))]),
            Some(4),
        )
        .unwrap();
        assert_eq!(
            member(Some(&updated), "staticHost"),
            Some(&FormValue::String("keep-me".to_owned()))
        );
        assert_eq!(
            member(Some(&updated), "liveText"),
            Some(&FormValue::String("patched".to_owned()))
        );
        assert_eq!(
            member(Some(&updated), "apiKey"),
            Some(&FormValue::String("sk-keep-secret".to_owned()))
        );
        assert_eq!(
            member(member(Some(&updated), "nested"), "fixed"),
            Some(&FormValue::Bool(true))
        );

        // 2. Replace resets volatile fields to base + section, preserving non-volatile staticHost & nested.fixed
        let replaced = plan_replace(
            &ctx,
            FormValue::object([("apiKey", FormValue::String("sk-new".to_owned()))]),
            Some(4),
        )
        .unwrap();
        assert_eq!(
            member(Some(&replaced), "staticHost"),
            Some(&FormValue::String("keep-me".to_owned()))
        );
        assert_eq!(
            member(Some(&replaced), "liveText"),
            Some(&FormValue::String("base-val".to_owned()))
        );
        assert_eq!(
            member(Some(&replaced), "apiKey"),
            Some(&FormValue::String("sk-new".to_owned()))
        );
        assert_eq!(member(member(Some(&replaced), "nested"), "items"), None);
        assert_eq!(
            member(member(Some(&replaced), "nested"), "fixed"),
            Some(&FormValue::Bool(true))
        );

        // 3. Mutate: unset on array element splices; unset with inherited own value restores base; unset without inherited deletes
        let mutated = plan_mutate(
            &ctx,
            vec![
                SettingsPathOpView::unset(["nested", "items", "0"]),
                SettingsPathOpView::unset(["liveText"]),
                SettingsPathOpView::unset(["apiKey"]),
            ],
            Some(4),
        )
        .unwrap();
        assert_eq!(
            member(member(Some(&mutated), "nested"), "items"),
            Some(&FormValue::Array(vec![FormValue::String("b".to_owned())]))
        );
        assert_eq!(
            member(Some(&mutated), "liveText"),
            Some(&FormValue::String("base-val".to_owned()))
        );
        assert_eq!(member(Some(&mutated), "apiKey"), None);

        // 4. Preconditions: missing schema, no volatile fields, non-volatile path, revision conflict
        let no_schema = WriteEntryContext {
            schema: None,
            ..ctx.clone()
        };
        assert_eq!(
            plan_update(&no_schema, FormValue::empty_object(), None)
                .unwrap_err()
                .code,
            SettingsFormErrorCode::EntryNotConfigurable
        );

        let no_vol = WriteEntryContext {
            schema: Some(FormSchemaNode::object([(
                "fixed",
                FormSchemaNode::string(),
            )])),
            ..ctx.clone()
        };
        assert_eq!(
            plan_update(&no_vol, FormValue::empty_object(), None)
                .unwrap_err()
                .code,
            SettingsFormErrorCode::NoVolatileFields
        );

        let bad_path = plan_mutate(
            &ctx,
            vec![SettingsPathOpView::set(
                ["nested", "fixed"],
                FormValue::Bool(false),
            )],
            Some(4),
        )
        .unwrap_err();
        assert_eq!(bad_path.code, SettingsFormErrorCode::NonVolatilePath);

        let bad_update_leaf = plan_update(
            &ctx,
            FormValue::object([("staticHost", FormValue::String("hack".to_owned()))]),
            Some(4),
        )
        .unwrap_err();
        assert_eq!(bad_update_leaf.code, SettingsFormErrorCode::NonVolatilePath);

        let conflict = plan_update(&ctx, FormValue::empty_object(), Some(3)).unwrap_err();
        assert_eq!(conflict.code, SettingsFormErrorCode::SettingsConflict);
        let detail = conflict.conflict.as_ref().unwrap();
        assert_eq!(detail.code, "SETTINGS_CONFLICT");
        assert_eq!(detail.expected, 3);
        assert_eq!(detail.actual, 4);

        // Non-finite float rejected cleanly
        let nan_err = plan_update(
            &ctx,
            FormValue::object([("liveText", FormValue::Float(f64::NAN))]),
            Some(4),
        )
        .unwrap_err();
        assert_eq!(nan_err.code, SettingsFormErrorCode::InvalidJsonShape);

        // Invalid array index ("01", "-1", out-of-bounds) rejected cleanly without panic
        for bad_idx in ["01", "-1", "99", "not-a-num", ""] {
            let err = plan_mutate(
                &ctx,
                vec![SettingsPathOpView::unset(["nested", "items", bad_idx])],
                Some(4),
            )
            .unwrap_err();
            assert_eq!(err.code, SettingsFormErrorCode::ArrayIndexOutOfRange);
        }

        // SettingsNamespaceView Debug redacts secret/value content
        let view = SettingsNamespaceView {
            auto_generate: true,
            ns: "my-plugin".to_owned(),
            schema: JsonValue::Object(BTreeMap::new()),
            value: JsonValue::object([("secret", JsonValue::String("DO_NOT_LEAK".to_owned()))]),
            base: None,
            user: None,
            applies: SETTINGS_APPLIES_LIVE,
            secrets: vec![SettingsSecretView {
                path: vec!["apiKey".to_owned()],
                set: true,
            }],
            revision: 4,
        };
        assert!(!format!("{view:?}").contains("DO_NOT_LEAK"));
    }

    #[test]
    fn edge_cases_js_expr_defaults_root_volatile_and_limits() {
        let schema = sample_plugin_schema();
        let form = volatile_form(&schema).unwrap().unwrap();

        // Only single-key { __jsExpr: string } counts as an expression
        assert!(is_js_expr(&FormValue::js_expr("a + b")));
        assert!(!is_js_expr(&FormValue::object([
            ("__jsExpr", FormValue::String("a".to_owned())),
            ("extra", FormValue::Int(1)),
        ])));
        assert!(!is_js_expr(&FormValue::object([(
            "__jsExpr",
            FormValue::Int(123)
        )])));

        // Non-expression __jsExpr object is projected field-by-field
        let fake_expr = FormValue::object([
            ("__jsExpr", FormValue::String("a".to_owned())),
            ("liveText", FormValue::String("kept".to_owned())),
        ]);
        assert_eq!(
            project_form(&form, &fake_expr).unwrap(),
            FormValue::object([("liveText", FormValue::String("kept".to_owned()))])
        );

        // apply_path_op falls back to schema meta.default for absent array and allows append at len
        let arr_schema = FormSchemaNode::object([(
            "tags",
            FormSchemaNode::array(FormSchemaNode::string())
                .volatile()
                .with_default(FormValue::Array(vec![
                    FormValue::String("d0".to_owned()),
                    FormValue::String("d1".to_owned()),
                ])),
        )]);
        let spliced = apply_path_op(
            &FormValue::empty_object(),
            &SettingsPathOpView::unset(["tags", "0"]),
            &arr_schema,
        )
        .unwrap();
        assert_eq!(
            member(Some(&spliced), "tags"),
            Some(&FormValue::Array(vec![FormValue::String("d1".to_owned())]))
        );
        let appended = apply_path_op(
            &spliced,
            &SettingsPathOpView::set(["tags", "1"], FormValue::String("d2".to_owned())),
            &arr_schema,
        )
        .unwrap();
        assert_eq!(
            member(Some(&appended), "tags"),
            Some(&FormValue::Array(vec![
                FormValue::String("d1".to_owned()),
                FormValue::String("d2".to_owned()),
            ]))
        );

        // Root-volatile schema strips entire raw object on write
        let root_vol_schema = FormSchemaNode::object([
            ("a", FormSchemaNode::string()),
            ("b", FormSchemaNode::number()),
        ])
        .volatile();
        let root_ctx = WriteEntryContext {
            ns: "root-vol".to_owned(),
            schema: Some(root_vol_schema),
            current_revision: Some(0),
            raw: FormValue::object([
                ("a", FormValue::String("old".to_owned())),
                ("b", FormValue::Int(1)),
            ]),
            inherited: FormValue::empty_object(),
        };
        let replaced = plan_replace(
            &root_ctx,
            FormValue::object([("a", FormValue::String("new".to_owned()))]),
            Some(0),
        )
        .unwrap();
        assert_eq!(
            replaced,
            FormValue::object([("a", FormValue::String("new".to_owned()))])
        );

        // EntryNoLongerConfigurable when descriptor disappeared
        let gone_ctx = WriteEntryContext {
            current_revision: None,
            ..root_ctx
        };
        assert_eq!(
            plan_update(&gone_ctx, FormValue::empty_object(), None)
                .unwrap_err()
                .code,
            SettingsFormErrorCode::EntryNoLongerConfigurable
        );

        // Empty namespace rejected cleanly
        let empty_ns = WriteEntryContext {
            ns: String::new(),
            ..gone_ctx
        };
        assert_eq!(
            plan_update(&empty_ns, FormValue::empty_object(), None)
                .unwrap_err()
                .code,
            SettingsFormErrorCode::InvalidNamespace
        );

        // Deep schema recursion rejected cleanly
        let mut deep_schema = FormSchemaNode::string().volatile();
        for _ in 0..=MAX_SCHEMA_DEPTH {
            deep_schema = FormSchemaNode::object([("k", deep_schema)]);
        }
        assert_eq!(
            volatile_form(&deep_schema).unwrap_err().code,
            SettingsFormErrorCode::LimitExceeded
        );

        // Overlong path rejected cleanly
        let long_path: Vec<&str> = vec!["a"; MAX_PATH_DEPTH + 1];
        assert_eq!(
            is_volatile_path(&schema, &long_path).unwrap_err().code,
            SettingsFormErrorCode::LimitExceeded
        );

        // Overlong key in legacy mapping rejected cleanly
        let huge_sec = "x".repeat(MAX_KEY_BYTES + 1);
        assert_eq!(
            legacy_section_target(&huge_sec, LegacyPlatform::NonWin32)
                .unwrap_err()
                .code,
            SettingsFormErrorCode::InputTooLarge
        );

        // JsonValue roundtrip and Volatile rejection in to_json
        let json_val = JsonValue::object([("k", JsonValue::String("v".to_owned()))]);
        let fv = FormValue::from_json(&json_val).unwrap();
        assert_eq!(fv.to_json().unwrap(), json_val);
        assert_eq!(
            FormValue::volatile(fv).to_json().unwrap_err().code,
            SettingsFormErrorCode::InvalidJsonShape
        );

        // HarnessError conversion preserves structured fields
        let err = plan_legacy_import(None, LegacyPlatform::Win32).unwrap();
        assert!(err.entries.is_empty());
        let conflict_err = SettingsFormError::conflict("ns-1", 1, 2, "test");
        let herr = conflict_err.into_harness_error();
        assert_eq!(herr.code, harness_types::ErrorCode::InvalidState);
        assert!(herr.found.contains("SETTINGS_CONFLICT"));
    }
}
