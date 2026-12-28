//! Preset composition inventory validation, flattening, and mounted-row projection.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:17-39`
//!     (`entryListProblem` recursive entry-list validation)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/composition-inventory.ts:11-205`
//!     (`CompositionRowEnablement`, `DisabledExpressionEvaluator`,
//!     `AgentPresetCompositionRow`, `activeCompositionModules`, `disabledContribution`,
//!     `combineDisabled`, `flattenRows`, `definitionComposition`, `mountedCompositionRows`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts:182-189` (`FiberState`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (closed enums for enablement, disabled state,
//!     and fiber state)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 recursion depth, row/node counts, byte
//!     caps, checked arithmetic, zero panics on malformed or non-ASCII inputs)

use std::fmt;
use std::str::FromStr;

use crate::{check_bytes, check_count, checked_inc, PresetError, PresetErrorCode};

/// Bar v2 cap on nested `group: true` recursion depth.
pub const MAX_COMPOSITION_DEPTH: usize = 32;
/// Bar v2 cap on emitted composition rows.
pub const MAX_COMPOSITION_ROWS: usize = 4_096;
/// Bar v2 cap on total visited composition tree nodes.
pub const MAX_COMPOSITION_NODES: usize = 16_384;
/// Bar v2 cap on entry identifier bytes.
pub const MAX_ENTRY_ID_BYTES: usize = 256;
/// Bar v2 cap on module specifier bytes.
pub const MAX_MODULE_NAME_BYTES: usize = 512;
/// Bar v2 cap on `!!js` expression bytes.
pub const MAX_EXPRESSION_BYTES: usize = 4_096;
/// Bar v2 cap on module base URL bytes.
pub const MAX_BASE_URL_BYTES: usize = 2_048;

/// Effective enablement of one composition row
/// (`agent-preset-registry/src/composition-inventory.ts:11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompositionRowEnablement {
    /// Row is enabled (`true`).
    Enabled,
    /// Row is disabled (`false`).
    Disabled,
    /// Row enablement depends on an unevaluated `!!js` disabled expression (`'conditional'`).
    Conditional,
}

impl CompositionRowEnablement {
    /// Return `Some(true)` / `Some(false)` when concrete, or `None` when conditional.
    pub const fn as_bool(self) -> Option<bool> {
        match self {
            Self::Enabled => Some(true),
            Self::Disabled => Some(false),
            Self::Conditional => None,
        }
    }

    /// Stable wire representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "true",
            Self::Disabled => "false",
            Self::Conditional => "conditional",
        }
    }
}

/// Three-valued disabled state matching `boolean | 'conditional'`
/// (`agent-preset-registry/src/composition-inventory.ts:86-118`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DisabledState {
    /// Disabled (`true`).
    True,
    /// Not disabled (`false`).
    False,
    /// Conditional (`'conditional'`).
    Conditional,
}

impl DisabledState {
    /// Convert effective disabled state to row enablement
    /// (`composition-inventory.ts:156`).
    pub const fn into_enablement(self) -> CompositionRowEnablement {
        match self {
            Self::True => CompositionRowEnablement::Disabled,
            Self::Conditional => CompositionRowEnablement::Conditional,
            Self::False => CompositionRowEnablement::Enabled,
        }
    }
}

/// Combine an ancestor group's disabled state with a row's own disabled contribution
/// (`agent-preset-registry/src/composition-inventory.ts:104-118`).
///
/// Any literal `True` disables; otherwise any `Conditional` stays conditional;
/// otherwise `False` (enabled).
pub const fn combine_disabled(outer: DisabledState, own: DisabledState) -> DisabledState {
    match (outer, own) {
        (DisabledState::True, _) | (_, DisabledState::True) => DisabledState::True,
        (DisabledState::Conditional, _) | (_, DisabledState::Conditional) => {
            DisabledState::Conditional
        }
        (DisabledState::False, DisabledState::False) => DisabledState::False,
    }
}

/// Injected shape of a raw `disabled` field or evaluator return value for JS
/// `Boolean(value)` and `isJsExpr(value)` semantics
/// (`agent-preset-registry/src/composition-inventory.ts:86-102`).
#[derive(Clone, PartialEq)]
pub enum RawDisabledValue {
    /// Absent / JS `undefined` (`Boolean(undefined) === false`).
    Undefined,
    /// JS `null` (`Boolean(null) === false`).
    Null,
    /// JS boolean literal.
    Bool(bool),
    /// JS IEEE-754 number (`0`, `-0`, and `NaN` are falsy; all other numbers are truthy).
    Number(f64),
    /// JS string (`""` is falsy; non-empty string is truthy).
    String(String),
    /// Non-null non-expression JS object (`Boolean({}) === true`).
    Object,
    /// JS array (`Boolean([]) === true`).
    Array,
    /// `!!js` expression object `{ __jsExpr: string }`.
    JsExpr(String),
}

impl Default for RawDisabledValue {
    fn default() -> Self {
        Self::Undefined
    }
}

impl fmt::Debug for RawDisabledValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Undefined => f.write_str("RawDisabledValue::Undefined"),
            Self::Null => f.write_str("RawDisabledValue::Null"),
            Self::Bool(b) => write!(f, "RawDisabledValue::Bool({b})"),
            Self::Number(n) => write!(f, "RawDisabledValue::Number({n})"),
            Self::String(s) => write!(f, "RawDisabledValue::String(<{} bytes>)", s.len()),
            Self::Object => f.write_str("RawDisabledValue::Object"),
            Self::Array => f.write_str("RawDisabledValue::Array"),
            Self::JsExpr(expr) => write!(f, "RawDisabledValue::JsExpr(<{} bytes>)", expr.len()),
        }
    }
}

/// Evaluate ECMAScript `Boolean(value)` truthiness on an injected [`RawDisabledValue`]
/// (`agent-preset-registry/src/composition-inventory.ts:94,101`).
pub fn js_to_boolean(value: &RawDisabledValue) -> bool {
    match value {
        RawDisabledValue::Undefined | RawDisabledValue::Null => false,
        RawDisabledValue::Bool(b) => *b,
        RawDisabledValue::Number(n) => !n.is_nan() && *n != 0.0,
        RawDisabledValue::String(s) => !s.is_empty(),
        RawDisabledValue::Object | RawDisabledValue::Array | RawDisabledValue::JsExpr(_) => true,
    }
}

/// Compute one `disabled` node's contribution to effective enablement
/// (`agent-preset-registry/src/composition-inventory.ts:86-102`).
///
/// A `RawDisabledValue::JsExpr` is passed to `evaluate_expression`; any `Err(_)`
/// refusal returns `DisabledState::Conditional` rather than guessing, while `Ok(val)`
/// coerces via `js_to_boolean(&val)`. All non-expression nodes coerce directly via
/// `js_to_boolean(value)`.
pub fn disabled_contribution<F, E>(
    value: &RawDisabledValue,
    mut evaluate_expression: F,
) -> Result<DisabledState, PresetError>
where
    F: FnMut(&str) -> Result<RawDisabledValue, E>,
{
    const LOC: &str =
        "harness-preset::composition::disabled_contribution (composition-inventory.ts:86-102)";
    match value {
        RawDisabledValue::JsExpr(expr) => {
            check_bytes("disabled_expression", expr.len(), MAX_EXPRESSION_BYTES, LOC)?;
            match evaluate_expression(expr) {
                Ok(evaluated) => {
                    if let RawDisabledValue::String(s) = &evaluated {
                        check_bytes("evaluated_string", s.len(), MAX_EXPRESSION_BYTES, LOC)?;
                    }
                    Ok(if js_to_boolean(&evaluated) {
                        DisabledState::True
                    } else {
                        DisabledState::False
                    })
                }
                Err(_) => Ok(DisabledState::Conditional),
            }
        }
        RawDisabledValue::String(s) => {
            check_bytes("disabled_string", s.len(), MAX_EXPRESSION_BYTES, LOC)?;
            Ok(if js_to_boolean(value) {
                DisabledState::True
            } else {
                DisabledState::False
            })
        }
        other => Ok(if js_to_boolean(other) {
            DisabledState::True
        } else {
            DisabledState::False
        }),
    }
}

/// Cordis fiber lifecycle state projected onto mounted composition rows
/// (`upstream/dsh/vendor/cordis/src/fiber.ts:182-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompositionFiberState {
    /// Waiting for required services (`0`).
    Pending,
    /// Plugin callback is running (`1`).
    Loading,
    /// Loaded and providing (`2`).
    Active,
    /// Activation or config failed (`3`).
    Failed,
    /// Fiber was removed and cannot restart (`4`).
    Disposed,
    /// Disposers are running (`5`).
    Unloading,
}

impl CompositionFiberState {
    /// All six states in upstream enum declaration order (`fiber.ts:182-189`).
    pub const ALL: [Self; 6] = [
        Self::Pending,
        Self::Loading,
        Self::Active,
        Self::Failed,
        Self::Disposed,
        Self::Unloading,
    ];

    /// Upstream numeric enum value (`fiber.ts:182-189`).
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Pending => 0,
            Self::Loading => 1,
            Self::Active => 2,
            Self::Failed => 3,
            Self::Disposed => 4,
            Self::Unloading => 5,
        }
    }

    /// Stable uppercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Loading => "LOADING",
            Self::Active => "ACTIVE",
            Self::Failed => "FAILED",
            Self::Disposed => "DISPOSED",
            Self::Unloading => "UNLOADING",
        }
    }

    /// Parse uppercase fiber state name.
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "PENDING" => Self::Pending,
            "LOADING" => Self::Loading,
            "ACTIVE" => Self::Active,
            "FAILED" => Self::Failed,
            "DISPOSED" => Self::Disposed,
            "UNLOADING" => Self::Unloading,
            _ => return None,
        })
    }
}

impl fmt::Display for CompositionFiberState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CompositionFiberState {
    type Err = PresetError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            PresetError::new(
                PresetErrorCode::InvalidVocabulary,
                "a FiberState name (PENDING|LOADING|ACTIVE|FAILED|DISPOSED|UNLOADING)",
                format!("value_len={}", s.len()),
                "harness-preset::composition::CompositionFiberState::from_str (fiber.ts:182-189)",
            )
        })
    }
}

/// One plugin row a preset composition names
/// (`agent-preset-registry/src/composition-inventory.ts:21-35`).
#[derive(Clone, PartialEq, Eq)]
pub struct AgentPresetCompositionRow {
    /// Relative entry id from a live mount or declared id before activation (`None` when absent/empty).
    pub entry_id: Option<String>,
    /// Module specifier the row names.
    pub module_name: String,
    /// Effective enablement, including disabled ancestor groups.
    pub enabled: CompositionRowEnablement,
    /// The row's own `!!js` disabled expression, when it carries one.
    pub condition: Option<String>,
    /// Root-fiber state, present only when read from a live mount.
    pub fiber_state: Option<CompositionFiberState>,
}

impl fmt::Debug for AgentPresetCompositionRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentPresetCompositionRow")
            .field("entry_id_len", &self.entry_id.as_ref().map(String::len))
            .field("module_name_len", &self.module_name.len())
            .field("enabled", &self.enabled)
            .field("condition_len", &self.condition.as_ref().map(String::len))
            .field("fiber_state", &self.fiber_state)
            .finish()
    }
}

/// Injected raw composition row validated by [`entry_list_problem`] and flattened by
/// [`definition_composition`] (`definition.ts:17-39`, `composition-inventory.ts:121-175`).
#[derive(Clone, PartialEq)]
pub struct RawEntryRow {
    /// Declared entry id (`None` if omitted or non-string; empty string also flattens to `None`).
    pub id: Option<String>,
    /// Plugin module specifier (`None` if omitted or non-string; empty string fails validation).
    pub name: Option<String>,
    /// Whether this row is a structural group (`group === true`).
    pub group: bool,
    /// Nested child node when `group == true`.
    pub config: Option<Box<RawCompositionNode>>,
    /// Raw `disabled` node.
    pub disabled: RawDisabledValue,
}

impl RawEntryRow {
    /// Construct an enabled leaf row with `name`.
    pub fn plugin(name: impl Into<String>) -> Self {
        Self {
            id: None,
            name: Some(name.into()),
            group: false,
            config: None,
            disabled: RawDisabledValue::Undefined,
        }
    }

    /// Construct a structural group row (`group = true`) with child list `children`.
    pub fn group(name: impl Into<String>, children: Vec<RawCompositionNode>) -> Self {
        Self {
            id: None,
            name: Some(name.into()),
            group: true,
            config: Some(Box::new(RawCompositionNode::List(children))),
            disabled: RawDisabledValue::Undefined,
        }
    }

    /// Set optional declared entry id.
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Set the raw `disabled` value.
    pub fn with_disabled(mut self, disabled: RawDisabledValue) -> Self {
        self.disabled = disabled;
        self
    }
}

impl fmt::Debug for RawEntryRow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawEntryRow")
            .field("id_len", &self.id.as_ref().map(String::len))
            .field("name_len", &self.name.as_ref().map(String::len))
            .field("group", &self.group)
            .field("has_config", &self.config.is_some())
            .field("disabled", &self.disabled)
            .finish()
    }
}

/// Injected parsed YAML node representing a composition list or malformed value
/// (`definition.ts:17-39`).
#[derive(Clone, PartialEq)]
pub enum RawCompositionNode {
    /// Sequence of child entries.
    List(Vec<RawCompositionNode>),
    /// Plain map entry candidate.
    Row(RawEntryRow),
    /// Non-list / non-object value (scalar, `null`, etc.).
    NonObject,
}

impl fmt::Debug for RawCompositionNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List(items) => write!(f, "RawCompositionNode::List(len={})", items.len()),
            Self::Row(row) => write!(f, "RawCompositionNode::Row({row:?})"),
            Self::NonObject => f.write_str("RawCompositionNode::NonObject"),
        }
    }
}

/// Output of [`definition_composition`]
/// (`agent-preset-registry/src/composition-inventory.ts:166-175`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefinitionCompositionResult {
    /// Flattened plugin rows in declaration order.
    Rows(Vec<AgentPresetCompositionRow>),
    /// First configuration diagnostic reported by [`entry_list_problem`].
    Broken(String),
}

/// Validate a parsed Cordis entry list, including nested `group: true` configs,
/// returning the first invalid row diagnostic or `None` when valid
/// (`agent-preset-registry/src/definition.ts:17-39`).
///
/// Fails closed with [`PresetErrorCode::LimitExceeded`] or [`PresetErrorCode::InputTooLarge`]
/// if Bar v2 recursion depth, node count, or field byte limits are exceeded.
pub fn entry_list_problem(rows: &RawCompositionNode) -> Result<Option<String>, PresetError> {
    let mut visited = 0usize;
    entry_list_problem_at(rows, "", 0, &mut visited)
}

fn entry_list_problem_at(
    rows: &RawCompositionNode,
    at: &str,
    depth: usize,
    visited: &mut usize,
) -> Result<Option<String>, PresetError> {
    const LOC: &str = "harness-preset::composition::entry_list_problem (definition.ts:17-39)";
    if depth > MAX_COMPOSITION_DEPTH {
        return Err(PresetError::limit_exceeded(
            "composition_depth",
            depth,
            MAX_COMPOSITION_DEPTH,
            LOC,
        ));
    }
    *visited = checked_inc(*visited, MAX_COMPOSITION_NODES, "composition_nodes", LOC)?;

    let RawCompositionNode::List(items) = rows else {
        let msg = if at.is_empty() {
            "the composition must be a top-level list of plugin rows".to_owned()
        } else {
            format!("group {at} must hold a list of plugin rows")
        };
        return Ok(Some(msg));
    };

    for (index, item) in items.iter().enumerate() {
        *visited = checked_inc(*visited, MAX_COMPOSITION_NODES, "composition_nodes", LOC)?;
        let one_based = index.checked_add(1).ok_or_else(|| {
            PresetError::limit_exceeded("row_index", usize::MAX, MAX_COMPOSITION_NODES, LOC)
        })?;
        let label = if at.is_empty() {
            format!("row {one_based}")
        } else {
            format!("{at} row {one_based}")
        };
        let RawCompositionNode::Row(row) = item else {
            return Ok(Some(format!(
                "{label} is not a plugin row (expected a map with a \"name\")"
            )));
        };
        if let Some(id) = &row.id {
            check_bytes("entry_id", id.len(), MAX_ENTRY_ID_BYTES, LOC)?;
        }
        let Some(name) = row.name.as_deref() else {
            return Ok(Some(format!(
                "{label} names no plugin (a \"name\" string is required)"
            )));
        };
        check_bytes("module_name", name.len(), MAX_MODULE_NAME_BYTES, LOC)?;
        if name.is_empty() {
            return Ok(Some(format!(
                "{label} names no plugin (a \"name\" string is required)"
            )));
        }
        if row.group {
            let next_depth = depth.checked_add(1).ok_or_else(|| {
                PresetError::limit_exceeded(
                    "composition_depth",
                    usize::MAX,
                    MAX_COMPOSITION_DEPTH,
                    LOC,
                )
            })?;
            match row.config.as_deref() {
                Some(nested) => {
                    if let Some(problem) = entry_list_problem_at(nested, &label, next_depth, visited)?
                    {
                        return Ok(Some(problem));
                    }
                }
                None => {
                    return Ok(Some(format!("group {label} must hold a list of plugin rows")));
                }
            }
        }
    }

    Ok(None)
}

/// Flatten declared child plugins for diagnostics before a successful activation
/// (`agent-preset-registry/src/composition-inventory.ts:133-175`).
///
/// Validates `rows` via [`entry_list_problem`] first; if broken, propagates
/// `DefinitionCompositionResult::Broken(problem)`. Otherwise flattens groups
/// recursively (emitting only leaf plugin rows while inheriting disabled state).
pub fn definition_composition<F, E>(
    rows: &RawCompositionNode,
    mut evaluate_expression: F,
) -> Result<DefinitionCompositionResult, PresetError>
where
    F: FnMut(&str) -> Result<RawDisabledValue, E>,
{
    if let Some(problem) = entry_list_problem(rows)? {
        return Ok(DefinitionCompositionResult::Broken(problem));
    }
    let mut found = Vec::new();
    let mut visited = 0usize;
    flatten_rows(
        rows,
        DisabledState::False,
        &mut evaluate_expression,
        &mut found,
        0,
        &mut visited,
    )?;
    Ok(DefinitionCompositionResult::Rows(found))
}

fn flatten_rows<F, E>(
    rows: &RawCompositionNode,
    outer_disabled: DisabledState,
    evaluate_expression: &mut F,
    found: &mut Vec<AgentPresetCompositionRow>,
    depth: usize,
    visited: &mut usize,
) -> Result<(), PresetError>
where
    F: FnMut(&str) -> Result<RawDisabledValue, E>,
{
    const LOC: &str = "harness-preset::composition::flatten_rows (composition-inventory.ts:133-160)";
    if depth > MAX_COMPOSITION_DEPTH {
        return Err(PresetError::limit_exceeded(
            "composition_depth",
            depth,
            MAX_COMPOSITION_DEPTH,
            LOC,
        ));
    }
    *visited = checked_inc(*visited, MAX_COMPOSITION_NODES, "composition_nodes", LOC)?;

    let RawCompositionNode::List(items) = rows else {
        return Ok(());
    };

    for item in items {
        *visited = checked_inc(*visited, MAX_COMPOSITION_NODES, "composition_nodes", LOC)?;
        let RawCompositionNode::Row(row) = item else {
            continue;
        };
        let own = disabled_contribution(&row.disabled, &mut *evaluate_expression)?;
        let disabled = combine_disabled(outer_disabled, own);
        if row.group {
            if let Some(nested) = row.config.as_deref() {
                let next_depth = depth.checked_add(1).ok_or_else(|| {
                    PresetError::limit_exceeded(
                        "composition_depth",
                        usize::MAX,
                        MAX_COMPOSITION_DEPTH,
                        LOC,
                    )
                })?;
                flatten_rows(
                    nested,
                    disabled,
                    evaluate_expression,
                    found,
                    next_depth,
                    visited,
                )?;
            }
            continue;
        }
        let next_rows = found.len().checked_add(1).ok_or_else(|| {
            PresetError::limit_exceeded("composition_rows", usize::MAX, MAX_COMPOSITION_ROWS, LOC)
        })?;
        check_count("composition_rows", next_rows, MAX_COMPOSITION_ROWS, LOC)?;

        let entry_id = match row.id.as_deref() {
            Some(id) if !id.is_empty() => {
                check_bytes("entry_id", id.len(), MAX_ENTRY_ID_BYTES, LOC)?;
                Some(id.to_owned())
            }
            _ => None,
        };
        let module_name = row.name.clone().unwrap_or_default();
        check_bytes("module_name", module_name.len(), MAX_MODULE_NAME_BYTES, LOC)?;
        let condition = match &row.disabled {
            RawDisabledValue::JsExpr(expr) => {
                check_bytes("disabled_expression", expr.len(), MAX_EXPRESSION_BYTES, LOC)?;
                Some(expr.clone())
            }
            _ => None,
        };
        found.push(AgentPresetCompositionRow {
            entry_id,
            module_name,
            enabled: disabled.into_enablement(),
            condition,
            fiber_state: None,
        });
    }
    Ok(())
}

/// Injected Loader entry snapshot used by [`mounted_composition_rows`] and
/// [`active_composition_modules`]
/// (`agent-preset-registry/src/composition-inventory.ts:67-84,177-205`).
#[derive(Clone, PartialEq, Eq)]
pub struct MountedEntrySnapshot {
    /// Full Loader entry id (typically `<owner_id>:<relative_id>`).
    pub id: String,
    /// Configured module specifier (`entry.options.name`).
    pub module_name: String,
    /// Whether this entry is a structural group (`entry.options.group`).
    pub group: bool,
    /// Loader's evaluated disabled flag (`entry.disabled`).
    pub disabled: bool,
    /// Optional `!!js` disabled expression when `isJsExpr(entry.options.disabled)`.
    pub disabled_condition: Option<String>,
    /// Current root-fiber state (`entry.fiber?.state`).
    pub fiber_state: Option<CompositionFiberState>,
    /// Declaring configuration's base URL, when available.
    pub base_url: Option<String>,
    /// Whether bare specifiers use the application's module base (`ownerTree === tree`).
    pub use_host_base: bool,
}

impl MountedEntrySnapshot {
    /// Construct an active non-group mounted entry snapshot.
    pub fn active(id: impl Into<String>, module_name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            module_name: module_name.into(),
            group: false,
            disabled: false,
            disabled_condition: None,
            fiber_state: Some(CompositionFiberState::Active),
            base_url: None,
            use_host_base: true,
        }
    }
}

impl fmt::Debug for MountedEntrySnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountedEntrySnapshot")
            .field("id_len", &self.id.len())
            .field("module_name_len", &self.module_name.len())
            .field("group", &self.group)
            .field("disabled", &self.disabled)
            .field(
                "disabled_condition_len",
                &self.disabled_condition.as_ref().map(String::len),
            )
            .field("fiber_state", &self.fiber_state)
            .field("base_url_len", &self.base_url.as_ref().map(String::len))
            .field("use_host_base", &self.use_host_base)
            .finish()
    }
}

/// Active module reference emitted by [`active_composition_modules`]
/// (`agent-preset-registry/src/composition-inventory.ts:53-62`).
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveCompositionModule {
    /// Configured module specifier.
    pub module_name: String,
    /// Declaring configuration's URL, when available.
    pub base_url: Option<String>,
    /// Whether bare specifiers use the application's module base.
    pub use_host_base: bool,
}

impl fmt::Debug for ActiveCompositionModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCompositionModule")
            .field("module_name_len", &self.module_name.len())
            .field("base_url_len", &self.base_url.as_ref().map(String::len))
            .field("use_host_base", &self.use_host_base)
            .finish()
    }
}

/// Project plugin rows of one live standing composition in Loader-entry order
/// (`agent-preset-registry/src/composition-inventory.ts:177-205`).
///
/// - Skips structural `group` entries.
/// - Strips `<owner_entry_id>:` prefix from `entry.id` when `owner_entry_id` is `Some`
///   and the prefix matches (UTF-8 safe, never panicking on unprefixed or non-ASCII ids).
/// - Maps `enabled = !entry.disabled`, preserving optional `condition` and `fiber_state`.
pub fn mounted_composition_rows(
    owner_entry_id: Option<&str>,
    entries: &[MountedEntrySnapshot],
) -> Result<Vec<AgentPresetCompositionRow>, PresetError> {
    const LOC: &str =
        "harness-preset::composition::mounted_composition_rows (composition-inventory.ts:177-205)";
    check_count("mounted_entries", entries.len(), MAX_COMPOSITION_ROWS, LOC)?;
    let prefix = match owner_entry_id {
        Some(owner) => {
            check_bytes("owner_entry_id", owner.len(), MAX_ENTRY_ID_BYTES, LOC)?;
            Some(format!("{owner}:"))
        }
        None => None,
    };

    let mut found = Vec::new();
    for entry in entries {
        check_bytes("entry_id", entry.id.len(), MAX_ENTRY_ID_BYTES, LOC)?;
        check_bytes(
            "module_name",
            entry.module_name.len(),
            MAX_MODULE_NAME_BYTES,
            LOC,
        )?;
        if let Some(cond) = &entry.disabled_condition {
            check_bytes("disabled_expression", cond.len(), MAX_EXPRESSION_BYTES, LOC)?;
        }
        if entry.group {
            continue;
        }
        let relative_id = match prefix.as_deref() {
            Some(pfx) => entry.id.strip_prefix(pfx).unwrap_or(entry.id.as_str()),
            None => entry.id.as_str(),
        };
        found.push(AgentPresetCompositionRow {
            entry_id: Some(relative_id.to_owned()),
            module_name: entry.module_name.clone(),
            enabled: if entry.disabled {
                CompositionRowEnablement::Disabled
            } else {
                CompositionRowEnablement::Enabled
            },
            condition: entry.disabled_condition.clone(),
            fiber_state: entry.fiber_state,
        });
    }
    Ok(found)
}

/// Read active module references from a live entry snapshot without exposing Loader entries
/// (`agent-preset-registry/src/composition-inventory.ts:67-84`).
pub fn active_composition_modules(
    entries: &[MountedEntrySnapshot],
) -> Result<Vec<ActiveCompositionModule>, PresetError> {
    const LOC: &str =
        "harness-preset::composition::active_composition_modules (composition-inventory.ts:67-84)";
    check_count("mounted_entries", entries.len(), MAX_COMPOSITION_ROWS, LOC)?;
    let mut modules = Vec::new();
    for entry in entries {
        check_bytes(
            "module_name",
            entry.module_name.len(),
            MAX_MODULE_NAME_BYTES,
            LOC,
        )?;
        if let Some(url) = &entry.base_url {
            check_bytes("base_url", url.len(), MAX_BASE_URL_BYTES, LOC)?;
        }
        if entry.group
            || entry.disabled
            || entry.fiber_state != Some(CompositionFiberState::Active)
        {
            continue;
        }
        modules.push(ActiveCompositionModule {
            module_name: entry.module_name.clone(),
            base_url: entry.base_url.clone(),
            use_host_base: entry.use_host_base,
        });
    }
    Ok(modules)
}
