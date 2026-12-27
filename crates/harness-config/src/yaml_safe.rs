//! Bounded YAML 1.2 parser built on `yaml-rust2`'s streaming event API (`Parser` +
//! `MarkedEventReceiver`) enforcing size, nesting depth, alias expansion caps, and explicit
//! `!!js` refusal before DOM materialization.
//!
//! Provenance:
//! - DSH: `upstream/dsh/vendor/include/src/index.ts:24-127` (`parseEntryYaml`, `tag:yaml.org,2002:js`,
//!   unresolved alias checks).
//! - Own design (`own-design`): `YamlLimits` pre-parse byte cap (1 MiB), depth cap (64), alias
//!   count & expanded-node caps (defending against alias fan-out), and explicit `!!js` refusal
//!   returning five-field `HarnessError`.

use std::collections::BTreeMap;

use harness_types::{ErrorCode, HarnessError};
use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser, Tag};
use yaml_rust2::scanner::{Marker, TScalarStyle};

/// Default maximum YAML document byte size (`1 MiB`).
pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;
/// Default maximum container nesting depth (`64`).
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default maximum number of YAML alias references per document (`64`).
pub const DEFAULT_MAX_ALIASES: usize = 64;
/// Default maximum total materialized nodes (including alias clones) per document (`65,536`).
pub const DEFAULT_MAX_EXPANDED_NODES: usize = 65_536;

/// Resource limits enforced on untrusted YAML inputs before and during parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_aliases: usize,
    pub max_expanded_nodes: usize,
}

impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_aliases: DEFAULT_MAX_ALIASES,
            max_expanded_nodes: DEFAULT_MAX_EXPANDED_NODES,
        }
    }
}

/// Safe, deterministic YAML 1.2 DOM value produced by [`parse_yaml_bounded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Int(i64),
    Real(String),
    String(String),
    Seq(Vec<ConfigValue>),
    Map(BTreeMap<String, ConfigValue>),
}

impl ConfigValue {
    /// Borrow as string slice if [`ConfigValue::String`].
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Return boolean if [`ConfigValue::Bool`].
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return integer if [`ConfigValue::Int`].
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    /// Borrow as sequence slice if [`ConfigValue::Seq`].
    pub fn as_seq(&self) -> Option<&[ConfigValue]> {
        match self {
            Self::Seq(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Borrow as string-keyed map if [`ConfigValue::Map`].
    pub fn as_map(&self) -> Option<&BTreeMap<String, ConfigValue>> {
        match self {
            Self::Map(map) => Some(map),
            _ => None,
        }
    }

    /// Human/machine-readable value kind label.
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "boolean",
            Self::Int(_) => "integer",
            Self::Real(_) => "float",
            Self::String(_) => "string",
            Self::Seq(_) => "sequence",
            Self::Map(_) => "mapping",
        }
    }

    /// Iteratively compute `(total_nodes, container_height)` for this subtree so alias
    /// expansion can validate both depth and node budget before cloning.
    /// Scalars have `container_height == 0`; empty or scalar-only sequences/mappings have `1`.
    fn subtree_metrics(&self) -> (usize, usize) {
        let mut nodes: usize = 0;
        let mut max_container_depth: usize = 0;
        let mut stack: Vec<(&ConfigValue, usize)> = vec![(self, 0)];
        while let Some((val, depth)) = stack.pop() {
            nodes = nodes.saturating_add(1);
            match val {
                Self::Seq(items) => {
                    let next_depth = depth.saturating_add(1);
                    if next_depth > max_container_depth {
                        max_container_depth = next_depth;
                    }
                    for item in items {
                        stack.push((item, next_depth));
                    }
                }
                Self::Map(map) => {
                    let next_depth = depth.saturating_add(1);
                    if next_depth > max_container_depth {
                        max_container_depth = next_depth;
                    }
                    for v in map.values() {
                        stack.push((v, next_depth));
                    }
                }
                _ => {}
            }
        }
        (nodes, max_container_depth)
    }

    fn key_string(&self) -> Option<String> {
        match self {
            Self::String(s) => Some(s.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Real(r) => Some(r.clone()),
            _ => None,
        }
    }
}

/// Parse a single YAML 1.2 document string under strict [`YamlLimits`], explicitly rejecting:
/// - inputs larger than `limits.max_bytes` (default 1 MiB)
/// - container depth exceeding `limits.max_depth` (default 64)
/// - alias references exceeding `limits.max_aliases` or total expanded nodes exceeding
///   `limits.max_expanded_nodes`
/// - unresolved aliases (alias without preceding anchor)
/// - `!!js` expression tags (with structured five-field [`HarnessError`])
/// - unknown custom tags or duplicate mapping keys
pub fn parse_yaml_bounded(
    source_name: &str,
    input: &str,
    limits: YamlLimits,
) -> Result<ConfigValue, HarnessError> {
    if input.len() > limits.max_bytes {
        return Err(HarnessError::new(
            ErrorCode::InvalidInput,
            format!("YAML input size <= {} bytes", limits.max_bytes),
            format!("input `{source_name}` is {} bytes", input.len()),
            format!("harness-config::yaml_safe::parse_yaml_bounded ({source_name})"),
            "split the configuration using `cordis:include` or keep each YAML file within 1 MiB",
        ));
    }

    let mut parser = Parser::new_from_str(input);
    let mut loader = BoundedLoader::new(source_name.to_owned(), limits);
    parser.load(&mut loader, false).map_err(|scan_err| {
        let mark = scan_err.marker();
        let info = scan_err.info();
        let lower = info.to_ascii_lowercase();
        let (code, expected, found, hint) = if lower.contains("anchor") || lower.contains("alias") {
            (
                ErrorCode::InvalidInput,
                "YAML alias referring to a preceding anchor",
                format!("unresolved alias: {info}"),
                "define the YAML `&anchor` before referencing it with `*alias`",
            )
        } else {
            (
                ErrorCode::SerializationError,
                "valid YAML 1.2 syntax",
                info.to_owned(),
                "fix the YAML syntax error at the reported line and column",
            )
        };
        HarnessError::new(
            code,
            expected,
            found,
            format!(
                "harness-config::yaml_safe::parse_yaml_bounded ({source_name}:{}:{})",
                mark.line(),
                mark.col() + 1
            ),
            hint,
        )
    })?;

    if let Some(err) = loader.error {
        return Err(err);
    }

    match loader.docs.len() {
        0 => Ok(ConfigValue::Null),
        1 => Ok(loader.docs.pop().unwrap()),
        n => Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "single YAML document per config file",
            format!("{n} YAML documents in `{source_name}`"),
            format!("harness-config::yaml_safe::parse_yaml_bounded ({source_name})"),
            "keep only one YAML document in cordis.yml / cordis.patch.yml",
        )),
    }
}

enum Frame {
    Seq {
        items: Vec<ConfigValue>,
        anchor_id: usize,
    },
    Map {
        entries: BTreeMap<String, ConfigValue>,
        pending_key: Option<String>,
        anchor_id: usize,
    },
}

struct AnchoredValue {
    value: ConfigValue,
    node_count: usize,
    height: usize,
}

struct BoundedLoader {
    source_name: String,
    limits: YamlLimits,
    docs: Vec<ConfigValue>,
    stack: Vec<Frame>,
    root_value: Option<ConfigValue>,
    anchors: BTreeMap<usize, AnchoredValue>,
    alias_count: usize,
    expanded_nodes: usize,
    error: Option<HarnessError>,
}

impl BoundedLoader {
    fn new(source_name: String, limits: YamlLimits) -> Self {
        Self {
            source_name,
            limits,
            docs: Vec::new(),
            stack: Vec::new(),
            root_value: None,
            anchors: BTreeMap::new(),
            alias_count: 0,
            expanded_nodes: 0,
            error: None,
        }
    }

    fn loc(&self, mark: Marker) -> String {
        format!(
            "harness-config::yaml_safe::parse_yaml_bounded ({}:{}:{})",
            self.source_name,
            mark.line(),
            mark.col() + 1
        )
    }

    fn check_tag(&self, tag: &Option<Tag>, mark: Marker) -> Result<(), HarnessError> {
        let Some(t) = tag else {
            return Ok(());
        };
        let is_js = (t.handle == "tag:yaml.org,2002:" && t.suffix == "js")
            || (t.handle == "!" && t.suffix == "js")
            || (t.handle == "!!" && t.suffix == "js");
        if is_js {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                "static YAML value (!!js expressions are not permitted)",
                format!(
                    "unsupported `!!js` expression tag at {}:{}",
                    mark.line(),
                    mark.col() + 1
                ),
                format!(
                    "{} (upstream: vendor/include/src/index.ts:24 JsExpr)",
                    self.loc(mark)
                ),
                "replace `!!js` dynamic expressions with static YAML values or explicit profile overlay patches",
            ));
        }
        if t.handle == "tag:yaml.org,2002:"
            && matches!(
                t.suffix.as_str(),
                "str" | "bool" | "int" | "float" | "null" | "seq" | "map"
            )
        {
            return Ok(());
        }
        Err(HarnessError::new(
            ErrorCode::InvalidInput,
            "standard YAML 1.2 core schema tag",
            format!("unsupported YAML tag `{}{}`", t.handle, t.suffix),
            self.loc(mark),
            "remove custom YAML tags and use standard YAML 1.2 core types",
        ))
    }

    fn bump_nodes(&mut self, delta: usize, mark: Marker) -> Result<(), HarnessError> {
        self.expanded_nodes = self.expanded_nodes.saturating_add(delta);
        if self.expanded_nodes > self.limits.max_expanded_nodes {
            return Err(HarnessError::new(
                ErrorCode::InvalidInput,
                format!(
                    "materialized YAML node count <= {}",
                    self.limits.max_expanded_nodes
                ),
                format!(
                    "YAML node expansion exceeded limit ({} > {})",
                    self.expanded_nodes, self.limits.max_expanded_nodes
                ),
                self.loc(mark),
                "reduce alias expansion fan-out or simplify the YAML structure",
            ));
        }
        Ok(())
    }

    fn push_value(
        &mut self,
        value: ConfigValue,
        anchor_id: usize,
        mark: Marker,
    ) -> Result<(), HarnessError> {
        if anchor_id > 0 {
            let (node_count, height) = value.subtree_metrics();
            self.anchors.insert(
                anchor_id,
                AnchoredValue {
                    value: value.clone(),
                    node_count,
                    height,
                },
            );
        }
        let loc = self.loc(mark);
        match self.stack.last_mut() {
            None => {
                self.root_value = Some(value);
                Ok(())
            }
            Some(Frame::Seq { items, .. }) => {
                items.push(value);
                Ok(())
            }
            Some(Frame::Map {
                entries,
                pending_key,
                ..
            }) => {
                if let Some(key) = pending_key.take() {
                    if entries.insert(key.clone(), value).is_some() {
                        return Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            format!("unique YAML mapping key `{key}`"),
                            format!("duplicate mapping key `{key}`"),
                            loc,
                            format!("remove duplicate key `{key}` from the YAML mapping"),
                        ));
                    }
                    Ok(())
                } else {
                    let key_str = value.key_string().ok_or_else(|| {
                        HarnessError::new(
                            ErrorCode::InvalidInput,
                            "scalar YAML mapping key",
                            format!("non-scalar mapping key ({})", value.kind_name()),
                            loc,
                            "use plain string/scalar keys in Cordis YAML mappings",
                        )
                    })?;
                    *pending_key = Some(key_str);
                    Ok(())
                }
            }
        }
    }

    fn handle_event(&mut self, ev: Event, mark: Marker) -> Result<(), HarnessError> {
        match ev {
            Event::StreamStart | Event::StreamEnd | Event::DocumentStart | Event::Nothing => Ok(()),
            Event::DocumentEnd => {
                let doc = self.root_value.take().unwrap_or(ConfigValue::Null);
                self.docs.push(doc);
                self.anchors.clear();
                Ok(())
            }
            Event::SequenceStart(anchor_id, tag) => {
                self.check_tag(&tag, mark)?;
                self.bump_nodes(1, mark)?;
                if self.stack.len() + 1 > self.limits.max_depth {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("YAML nesting depth <= {}", self.limits.max_depth),
                        format!("nesting depth exceeded {}", self.limits.max_depth),
                        self.loc(mark),
                        "flatten deeply nested YAML sequences/mappings",
                    ));
                }
                self.stack.push(Frame::Seq {
                    items: Vec::new(),
                    anchor_id,
                });
                Ok(())
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq { items, anchor_id }) = self.stack.pop() else {
                    return Err(HarnessError::new(
                        ErrorCode::SerializationError,
                        "matching SequenceStart",
                        "unmatched SequenceEnd",
                        self.loc(mark),
                        "fix YAML sequence structure",
                    ));
                };
                self.push_value(ConfigValue::Seq(items), anchor_id, mark)
            }
            Event::MappingStart(anchor_id, tag) => {
                self.check_tag(&tag, mark)?;
                self.bump_nodes(1, mark)?;
                if self.stack.len() + 1 > self.limits.max_depth {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("YAML nesting depth <= {}", self.limits.max_depth),
                        format!("nesting depth exceeded {}", self.limits.max_depth),
                        self.loc(mark),
                        "flatten deeply nested YAML mappings",
                    ));
                }
                self.stack.push(Frame::Map {
                    entries: BTreeMap::new(),
                    pending_key: None,
                    anchor_id,
                });
                Ok(())
            }
            Event::MappingEnd => {
                let Some(Frame::Map {
                    entries,
                    pending_key: None,
                    anchor_id,
                }) = self.stack.pop()
                else {
                    return Err(HarnessError::new(
                        ErrorCode::SerializationError,
                        "balanced YAML mapping",
                        "unbalanced MappingEnd",
                        self.loc(mark),
                        "ensure every YAML mapping key has a value",
                    ));
                };
                self.push_value(ConfigValue::Map(entries), anchor_id, mark)
            }
            Event::Scalar(raw, style, anchor_id, tag) => {
                self.check_tag(&tag, mark)?;
                self.bump_nodes(1, mark)?;
                let value = parse_scalar(raw, style, tag.as_ref(), &self.loc(mark))?;
                self.push_value(value, anchor_id, mark)
            }
            Event::Alias(id) => {
                self.alias_count += 1;
                if self.alias_count > self.limits.max_aliases {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("YAML alias count <= {}", self.limits.max_aliases),
                        format!("alias count exceeded {}", self.limits.max_aliases),
                        self.loc(mark),
                        "inline repeated YAML fragments instead of excessive aliases",
                    ));
                }
                let Some(anchored) = self.anchors.get(&id) else {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        "YAML alias referring to a preceding anchor",
                        format!("unresolved alias id {id}"),
                        format!(
                            "{} (upstream: vendor/include/src/index.ts:106 unresolvedAliases)",
                            self.loc(mark)
                        ),
                        "define the YAML `&anchor` before referencing it with `*alias`",
                    ));
                };
                let added_nodes = anchored.node_count;
                let target_height = anchored.height;
                let combined_depth = self.stack.len().saturating_add(target_height);
                if combined_depth > self.limits.max_depth {
                    return Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        format!("YAML nesting depth <= {}", self.limits.max_depth),
                        format!(
                            "alias expansion nesting depth exceeded {} ({} + {} = {})",
                            self.limits.max_depth,
                            self.stack.len(),
                            target_height,
                            combined_depth
                        ),
                        self.loc(mark),
                        "reduce nested YAML alias chains so expanded depth stays within limit",
                    ));
                }
                self.bump_nodes(added_nodes, mark)?;
                let target = self
                    .anchors
                    .get(&id)
                    .expect("verified anchor exists")
                    .value
                    .clone();
                self.push_value(target, 0, mark)
            }
        }
    }
}

impl MarkedEventReceiver for BoundedLoader {
    fn on_event(&mut self, ev: Event, mark: Marker) {
        if self.error.is_some() {
            return;
        }
        if let Err(err) = self.handle_event(ev, mark) {
            self.error = Some(err);
        }
    }
}

fn parse_scalar(
    raw: String,
    style: TScalarStyle,
    tag: Option<&Tag>,
    location: &str,
) -> Result<ConfigValue, HarnessError> {
    if style != TScalarStyle::Plain {
        return Ok(ConfigValue::String(raw));
    }
    if let Some(t) = tag {
        if t.handle == "tag:yaml.org,2002:" {
            return match t.suffix.as_str() {
                "str" => Ok(ConfigValue::String(raw)),
                "null" => match raw.as_str() {
                    "" | "~" | "null" | "Null" | "NULL" => Ok(ConfigValue::Null),
                    _ => Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        "valid YAML !!null scalar",
                        format!("{raw:?}"),
                        location,
                        "use `null` or `~` for !!null",
                    )),
                },
                "bool" => match raw.as_str() {
                    "true" | "True" | "TRUE" => Ok(ConfigValue::Bool(true)),
                    "false" | "False" | "FALSE" => Ok(ConfigValue::Bool(false)),
                    _ => Err(HarnessError::new(
                        ErrorCode::InvalidInput,
                        "valid YAML !!bool scalar",
                        format!("{raw:?}"),
                        location,
                        "use `true` or `false` for !!bool",
                    )),
                },
                "int" => parse_yaml_int(&raw)
                    .map(ConfigValue::Int)
                    .ok_or_else(|| {
                        HarnessError::new(
                            ErrorCode::InvalidInput,
                            "valid YAML !!int scalar",
                            format!("{raw:?}"),
                            location,
                            "supply a valid 64-bit integer for !!int",
                        )
                    }),
                "float" => {
                    if looks_like_yaml_float(&raw) {
                        Ok(ConfigValue::Real(raw))
                    } else {
                        Err(HarnessError::new(
                            ErrorCode::InvalidInput,
                            "valid YAML !!float scalar",
                            format!("{raw:?}"),
                            location,
                            "supply a valid floating-point number for !!float",
                        ))
                    }
                }
                _ => Ok(ConfigValue::String(raw)),
            };
        }
    }

    // YAML 1.2 Core Schema plain scalar resolution.
    match raw.as_str() {
        "" | "~" | "null" | "Null" | "NULL" => return Ok(ConfigValue::Null),
        "true" | "True" | "TRUE" => return Ok(ConfigValue::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(ConfigValue::Bool(false)),
        _ => {}
    }
    if let Some(i) = parse_yaml_int(&raw) {
        return Ok(ConfigValue::Int(i));
    }
    if looks_like_yaml_float(&raw) {
        return Ok(ConfigValue::Real(raw));
    }
    Ok(ConfigValue::String(raw))
}

fn parse_yaml_int(s: &str) -> Option<i64> {
    if let Some(hex) = s.strip_prefix("0x") {
        return i64::from_str_radix(hex, 16).ok();
    }
    if let Some(oct) = s.strip_prefix("0o") {
        return i64::from_str_radix(oct, 8).ok();
    }
    s.parse::<i64>().ok()
}

fn looks_like_yaml_float(s: &str) -> bool {
    if matches!(
        s,
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" | "-.inf" | "-.Inf" | "-.INF"
            | ".nan" | ".NaN" | ".NAN"
    ) {
        return true;
    }
    s.bytes().any(|b| b.is_ascii_digit())
        && (s.contains('.') || s.contains('e') || s.contains('E'))
        && s.parse::<f64>().is_ok()
}
