//! Pure-`std` fail-closed `SKILL.md` YAML frontmatter parser and invocation policy validator.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:957-993` (`parseSkillContent`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:1066-1155` (`parseFrontmatter`,
//!     `findClosingFrontmatter`, `stringField`, `optionalString`, `parseInvocationPolicy`,
//!     `rejectLegacyInvocationKey`, `frontmatterBoolean`, `optionalMetadata`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/style.txt:36-46` (fail-closed validation separating raw text from
//!     validated [`ParsedSkill`])
//!   - `AGENTS.md` §6 (structured error messages without leaking raw file body)
//! - **Own design (`own-design`)**:
//!   - Pure-`std` YAML mapping subset parser (zero third-party YAML crates in `harness-skill`):
//!     supports key-value mappings, comments, single/double-quoted scalars, plain scalars,
//!     folded/literal block scalars (`>`, `>-`, `|+`, `|`, `|-`, `>+`), nested indented mappings
//!     (for `metadata`), block sequences (`- item`), and inline flow sequences/maps. Rejects tabs
//!     for indentation, unclosed quotes, duplicate keys, anchors/aliases/tags, and non-mapping
//!     roots fail-closed.

use std::collections::BTreeMap;

use harness_settings::SettingValue;

use crate::error::SkillError;
use crate::seam::{is_skill_name, SkillInvocationPolicy};

/// Validated frontmatter + markdown body parsed from one `SKILL.md` / `.md` file
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:122-128`).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedSkill {
    pub path: String,
    pub name: String,
    pub description: String,
    pub when_to_use: Option<String>,
    pub invocation: SkillInvocationPolicy,
    pub metadata: Option<BTreeMap<String, SettingValue>>,
    pub content: String,
}

/// Raw split of YAML frontmatter data and trailing markdown body
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:1066-1077`).
#[derive(Debug, Clone, PartialEq)]
pub struct RawFrontmatter {
    pub data: BTreeMap<String, SettingValue>,
    pub body: String,
}

/// Split and parse leading `---` ... `---` YAML frontmatter from `raw`.
///
/// Returns:
/// - `Ok(None)` when `raw` does not begin with a `---` frontmatter block or lacks a closing `---`.
/// - `Err(SkillError)` when the frontmatter YAML is malformed or does not parse to a mapping.
pub fn parse_frontmatter(raw: &str) -> Result<Option<RawFrontmatter>, SkillError> {
    let location =
        "harness-skill::frontmatter::parse_frontmatter (upstream: packages/skill/skill-filesystem/src/index.ts:1066-1091)";
    let Some(first_nl) = raw.find('\n') else {
        return Ok(None);
    };
    let first_line = raw[..first_nl].strip_suffix('\r').unwrap_or(&raw[..first_nl]);
    if first_line != "---" {
        return Ok(None);
    }
    let start = first_nl + 1;
    let Some((closing_start, body_start)) = find_closing_frontmatter(raw, start) else {
        return Ok(None);
    };
    let yaml_slice = &raw[start..closing_start];
    let data = parse_yaml_mapping(yaml_slice, location)?;
    Ok(Some(RawFrontmatter {
        data,
        body: raw[body_start..].to_owned(),
    }))
}

fn find_closing_frontmatter(raw: &str, start: usize) -> Option<(usize, usize)> {
    let mut line_start = start;
    while line_start <= raw.len() {
        let next_nl = raw[line_start..].find('\n').map(|off| line_start + off);
        let line_end = next_nl.unwrap_or(raw.len());
        let line = raw[line_start..line_end]
            .strip_suffix('\r')
            .unwrap_or(&raw[line_start..line_end]);
        if line == "---" {
            let body_start = next_nl.map_or(raw.len(), |nl| nl + 1);
            return Some((line_start, body_start));
        }
        line_start = next_nl? + 1;
    }
    None
}

/// Parse and validate one skill file's frontmatter and body
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:957-993`).
pub fn parse_skill_content(resolved_path: &str, raw_content: &str) -> Result<ParsedSkill, SkillError> {
    let location =
        "harness-skill::frontmatter::parse_skill_content (upstream: packages/skill/skill-filesystem/src/index.ts:957-993)";
    let parsed = parse_frontmatter(raw_content)?.ok_or_else(|| {
        SkillError::invalid_definition(
            "leading YAML frontmatter delimited by `---` lines",
            "missing YAML frontmatter",
            location,
            "add a leading `---` YAML frontmatter block with `name` and `description`",
        )
    })?;

    let name = string_field(&parsed.data, "name").ok_or_else(|| {
        SkillError::invalid_definition(
            "non-empty string `name` in frontmatter",
            "missing or non-string `name`",
            location,
            "add `name: <kebab-case-skill-name>` to frontmatter",
        )
    })?;
    let description = string_field(&parsed.data, "description").ok_or_else(|| {
        SkillError::invalid_definition(
            "non-empty string `description` in frontmatter",
            "missing or non-string `description`",
            location,
            "add a non-empty `description` string to frontmatter",
        )
    })?;
    if !is_skill_name(&name) {
        return Err(SkillError::invalid_definition(
            "valid kebab-case skill name matching ^[a-z0-9]+(?:-[a-z0-9]+)*$",
            format!("invalid skill name \"{name}\""),
            location,
            "rename skill to lowercase ASCII letters, digits, and single interior hyphens",
        ));
    }

    let invocation = parse_invocation_policy(&parsed.data)?;
    let when_to_use = string_field(&parsed.data, "whenToUse");
    let metadata = parsed
        .data
        .get("metadata")
        .and_then(SettingValue::as_object)
        .cloned();

    Ok(ParsedSkill {
        path: resolved_path.to_owned(),
        name,
        description,
        when_to_use,
        invocation,
        metadata,
        content: parsed.body.trim().to_owned(),
    })
}

/// Parse `disable-model-invocation` and `user-invocable` frontmatter controls while rejecting
/// legacy camelCase keys fail-closed
/// (`upstream/dsh/packages/skill/skill-filesystem/src/index.ts:1103-1145`).
pub fn parse_invocation_policy(
    data: &BTreeMap<String, SettingValue>,
) -> Result<SkillInvocationPolicy, SkillError> {
    reject_legacy_key(data, "disableModelInvocation", "disable-model-invocation")?;
    reject_legacy_key(data, "modelInvocable", "disable-model-invocation")?;
    reject_legacy_key(data, "userInvocable", "user-invocable")?;

    let disable_model = frontmatter_boolean(data, "disable-model-invocation")?;
    let user_invocable = frontmatter_boolean(data, "user-invocable")?;
    Ok(SkillInvocationPolicy {
        model_invocable: disable_model != Some(true),
        user_invocable: user_invocable != Some(false),
    })
}

fn reject_legacy_key(
    data: &BTreeMap<String, SettingValue>,
    legacy: &str,
    canonical: &str,
) -> Result<(), SkillError> {
    if data.contains_key(legacy) {
        return Err(SkillError::invalid_definition(
            format!("canonical frontmatter key `{canonical}`"),
            format!("unsupported legacy frontmatter key `{legacy}`"),
            "harness-skill::frontmatter::parse_invocation_policy (upstream: packages/skill/skill-filesystem/src/index.ts:1116-1120)",
            format!("replace `{legacy}` with `{canonical}`"),
        ));
    }
    Ok(())
}

fn frontmatter_boolean(
    data: &BTreeMap<String, SettingValue>,
    key: &str,
) -> Result<Option<bool>, SkillError> {
    let Some(val) = data.get(key) else {
        return Ok(None);
    };
    let parsed = match val {
        SettingValue::Bool(b) => Some(*b),
        SettingValue::Int(1) => Some(true),
        SettingValue::Int(0) => Some(false),
        SettingValue::String(s) => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    };
    parsed.map(Some).ok_or_else(|| {
        SkillError::invalid_definition(
            format!("boolean value for frontmatter key `{key}`"),
            format!("invalid non-boolean value (kind={}) for `{key}`", val.kind_name()),
            "harness-skill::frontmatter::frontmatter_boolean (upstream: packages/skill/skill-filesystem/src/index.ts:1122-1145)",
            format!("set `{key}` to true/false (or yes/no/on/off/1/0)"),
        )
    })
}

fn string_field(data: &BTreeMap<String, SettingValue>, key: &str) -> Option<String> {
    data.get(key)
        .and_then(SettingValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

// ---------------------------------------------------------------------------
// Minimal pure-std fail-closed YAML frontmatter mapping parser
// ---------------------------------------------------------------------------

const MAX_YAML_NESTING_DEPTH: usize = 32;

struct YamlLine<'a> {
    line_no: usize,
    indent: usize,
    text: &'a str,
}

fn parse_yaml_mapping(
    yaml: &str,
    location: &'static str,
) -> Result<BTreeMap<String, SettingValue>, SkillError> {
    let mut lines: Vec<YamlLine<'_>> = Vec::new();
    for (idx, raw_line) in yaml.split('\n').enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let leading_tabs = line.bytes().take_while(|&b| b == b' ' || b == b'\t').any(|b| b == b'\t');
        if leading_tabs && !line.trim().is_empty() && !line.trim_start().starts_with('#') {
            return Err(yaml_err(
                location,
                "spaces for YAML indentation",
                format!("tab indentation on frontmatter line {line_no}"),
            ));
        }
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = &line[indent..];
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        lines.push(YamlLine {
            line_no,
            indent,
            text: trimmed,
        });
    }

    if lines.is_empty() {
        return Err(yaml_err(
            location,
            "non-empty YAML mapping object",
            "empty YAML frontmatter",
        ));
    }
    let base_indent = lines[0].indent;
    let raw_lines: Vec<&str> = yaml
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut pos = 0usize;
    let map = parse_mapping_block(&lines, &raw_lines, &mut pos, base_indent, location, 0)?;
    if pos != lines.len() {
        return Err(yaml_err(
            location,
            "consistent frontmatter indentation",
            format!("unexpected indentation on frontmatter line {}", lines[pos].line_no),
        ));
    }
    Ok(map)
}

fn parse_mapping_block(
    lines: &[YamlLine<'_>],
    raw_lines: &[&str],
    pos: &mut usize,
    expected_indent: usize,
    location: &'static str,
    depth: usize,
) -> Result<BTreeMap<String, SettingValue>, SkillError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        let line_no = lines.get(*pos).map_or(0, |l| l.line_no);
        return Err(yaml_err(
            location,
            format!("YAML nesting depth <= {MAX_YAML_NESTING_DEPTH}"),
            format!("YAML nesting depth exceeded {MAX_YAML_NESTING_DEPTH} on line {line_no}"),
        ));
    }
    let mut map = BTreeMap::new();
    while *pos < lines.len() {
        let line = &lines[*pos];
        if line.indent < expected_indent {
            break;
        }
        if line.indent > expected_indent {
            return Err(yaml_err(
                location,
                format!("mapping entry at indent {expected_indent}"),
                format!("unexpected deeper indent {} on line {}", line.indent, line.line_no),
            ));
        }
        if line.text == "..." || line.text == "---" {
            return Err(yaml_err(
                location,
                "single-document YAML mapping",
                format!("unexpected document marker on line {}", line.line_no),
            ));
        }
        if line.text.starts_with("- ") || line.text == "-" {
            return Err(yaml_err(
                location,
                "YAML mapping key: value",
                format!("sequence item at mapping level on line {}", line.line_no),
            ));
        }
        let (key, rest) = split_key_value(line.text, line.line_no, location)?;
        if map.contains_key(&key) {
            return Err(yaml_err(
                location,
                format!("unique mapping key `{key}`"),
                format!("duplicate key `{key}` on line {}", line.line_no),
            ));
        }
        let line_no = line.line_no;
        *pos += 1;

        let value = if rest.is_empty() {
            // Nested block (mapping or sequence) or null
            if *pos < lines.len() && lines[*pos].indent > expected_indent {
                let child_indent = lines[*pos].indent;
                if lines[*pos].text.starts_with("- ") || lines[*pos].text == "-" {
                    SettingValue::Array(parse_sequence_block(
                        lines,
                        raw_lines,
                        pos,
                        child_indent,
                        location,
                        depth + 1,
                    )?)
                } else {
                    SettingValue::Object(parse_mapping_block(
                        lines,
                        raw_lines,
                        pos,
                        child_indent,
                        location,
                        depth + 1,
                    )?)
                }
            } else {
                SettingValue::Null
            }
        } else if is_block_scalar_header(rest) {
            let text = parse_block_scalar(
                rest,
                line_no,
                expected_indent,
                lines,
                raw_lines,
                pos,
                location,
            )?;
            SettingValue::String(text)
        } else {
            parse_inline_value(rest, line_no, location, depth + 1)?
        };
        map.insert(key, value);
    }
    Ok(map)
}

fn parse_sequence_block(
    lines: &[YamlLine<'_>],
    raw_lines: &[&str],
    pos: &mut usize,
    expected_indent: usize,
    location: &'static str,
    depth: usize,
) -> Result<Vec<SettingValue>, SkillError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        let line_no = lines.get(*pos).map_or(0, |l| l.line_no);
        return Err(yaml_err(
            location,
            format!("YAML nesting depth <= {MAX_YAML_NESTING_DEPTH}"),
            format!("YAML nesting depth exceeded {MAX_YAML_NESTING_DEPTH} on line {line_no}"),
        ));
    }
    let mut items = Vec::new();
    while *pos < lines.len() {
        let line = &lines[*pos];
        if line.indent < expected_indent {
            break;
        }
        if line.indent > expected_indent {
            return Err(yaml_err(
                location,
                format!("sequence item at indent {expected_indent}"),
                format!("unexpected indent {} on line {}", line.indent, line.line_no),
            ));
        }
        let rest = if let Some(r) = line.text.strip_prefix("- ") {
            r.trim_start()
        } else if line.text == "-" {
            ""
        } else {
            break;
        };
        let line_no = line.line_no;
        *pos += 1;
        if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > expected_indent {
                let child_indent = lines[*pos].indent;
                let obj =
                    parse_mapping_block(lines, raw_lines, pos, child_indent, location, depth + 1)?;
                items.push(SettingValue::Object(obj));
            } else {
                items.push(SettingValue::Null);
            }
        } else {
            items.push(parse_inline_value(rest, line_no, location, depth + 1)?);
        }
    }
    Ok(items)
}

fn is_block_scalar_header(rest: &str) -> bool {
    let stripped = strip_inline_comment(rest).trim();
    matches!(stripped, "|" | "|-" | "|+" | ">" | ">-" | ">+")
}

fn parse_block_scalar(
    header: &str,
    header_line_no: usize,
    parent_indent: usize,
    lines: &[YamlLine<'_>],
    raw_lines: &[&str],
    pos: &mut usize,
    location: &'static str,
) -> Result<String, SkillError> {
    let header = strip_inline_comment(header).trim();
    let folded = header.starts_with('>');
    let chomp = if header.ends_with('-') {
        -1
    } else if header.ends_with('+') {
        1
    } else {
        0
    };

    // Advance `lines` cursor past all lines strictly deeper than parent_indent.
    let end_line_no = if *pos < lines.len() && lines[*pos].indent > parent_indent {
        while *pos < lines.len() && lines[*pos].indent > parent_indent {
            *pos += 1;
        }
        if *pos < lines.len() {
            lines[*pos].line_no - 1
        } else {
            raw_lines.len()
        }
    } else {
        return Ok(String::new());
    };

    let content_raw = &raw_lines[header_line_no..end_line_no];
    // Find block indentation from first non-empty line
    let Some(block_indent) = content_raw
        .iter()
        .filter(|l| !l.trim().is_empty())
        .map(|l| l.bytes().take_while(|&b| b == b' ').count())
        .next()
    else {
        return Ok(String::new());
    };

    if block_indent <= parent_indent {
        return Err(yaml_err(
            location,
            "indented block scalar body",
            format!("block scalar after line {header_line_no} is not indented"),
        ));
    }

    let mut body_lines: Vec<&str> = Vec::new();
    for raw in content_raw {
        if raw.trim().is_empty() {
            body_lines.push("");
        } else if raw.len() >= block_indent && raw.as_bytes()[..block_indent].iter().all(|&b| b == b' ') {
            body_lines.push(&raw[block_indent..]);
        } else {
            return Err(yaml_err(
                location,
                format!("block scalar line indented by at least {block_indent} spaces"),
                format!("under-indented block scalar line after line {header_line_no}"),
            ));
        }
    }

    let mut trailing_empty = 0usize;
    while body_lines.last() == Some(&"") {
        body_lines.pop();
        trailing_empty += 1;
    }

    let mut out = String::new();
    if folded {
        for (i, line) in body_lines.iter().enumerate() {
            if i > 0 {
                if line.is_empty() || body_lines[i - 1].is_empty() {
                    out.push('\n');
                } else {
                    out.push(' ');
                }
            }
            out.push_str(line);
        }
    } else {
        out.push_str(&body_lines.join("\n"));
    }

    match chomp {
        -1 => {}
        0 => {
            if !out.is_empty() {
                out.push('\n');
            }
        }
        _ => {
            if !out.is_empty() {
                out.push('\n');
            }
            for _ in 0..trailing_empty {
                out.push('\n');
            }
        }
    }
    Ok(out)
}

fn split_key_value<'a>(
    line: &'a str,
    line_no: usize,
    location: &'static str,
) -> Result<(String, &'a str), SkillError> {
    let bytes = line.as_bytes();
    if bytes.first() == Some(&b'"') || bytes.first() == Some(&b'\'') {
        let (key, consumed) = parse_quoted_string(line, line_no, location)?;
        let rest = line[consumed..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            return Err(yaml_err(
                location,
                "':' after quoted YAML key",
                format!("missing ':' on line {line_no}"),
            ));
        };
        if !after_colon.is_empty() && !after_colon.starts_with(' ') && !after_colon.starts_with('\t') {
            return Err(yaml_err(
                location,
                "whitespace after ':'",
                format!("missing space after ':' on line {line_no}"),
            ));
        }
        return Ok((key, after_colon.trim_start()));
    }

    // Unquoted key: find first ':' followed by EOL or whitespace
    let mut colon_pos = None;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b':' && (i + 1 == bytes.len() || bytes[i + 1] == b' ' || bytes[i + 1] == b'\t') {
            colon_pos = Some(i);
            break;
        }
    }
    let Some(colon) = colon_pos else {
        return Err(yaml_err(
            location,
            "YAML `key: value` entry",
            format!("missing ':' separator on line {line_no}"),
        ));
    };
    let key = line[..colon].trim();
    if key.is_empty() {
        return Err(yaml_err(
            location,
            "non-empty YAML mapping key",
            format!("empty key on line {line_no}"),
        ));
    }
    let after = line[colon + 1..].trim_start();
    Ok((key.to_owned(), after))
}

fn parse_inline_value(
    raw: &str,
    line_no: usize,
    location: &'static str,
    depth: usize,
) -> Result<SettingValue, SkillError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(yaml_err(
            location,
            format!("YAML nesting depth <= {MAX_YAML_NESTING_DEPTH}"),
            format!("YAML nesting depth exceeded {MAX_YAML_NESTING_DEPTH} on line {line_no}"),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(SettingValue::Null);
    }
    if trimmed.starts_with('&') || trimmed.starts_with('*') || trimmed.starts_with('!') {
        return Err(yaml_err(
            location,
            "plain/quoted YAML scalar or flow collection without anchors/aliases/tags",
            format!("unsupported YAML anchor/alias/tag on line {line_no}"),
        ));
    }
    if trimmed.starts_with('"') || trimmed.starts_with('\'') {
        let (s, consumed) = parse_quoted_string(trimmed, line_no, location)?;
        let trailing = strip_inline_comment(&trimmed[consumed..]).trim();
        if !trailing.is_empty() {
            return Err(yaml_err(
                location,
                "end of line after quoted scalar",
                format!("unexpected trailing tokens after quoted string on line {line_no}"),
            ));
        }
        return Ok(SettingValue::String(s));
    }
    if trimmed.starts_with('[') {
        return parse_flow_array(trimmed, line_no, location, depth);
    }
    if trimmed.starts_with('{') {
        return parse_flow_object(trimmed, line_no, location, depth);
    }

    let clean = strip_inline_comment(trimmed).trim();
    Ok(parse_plain_scalar(clean))
}

fn parse_flow_array(
    raw: &str,
    line_no: usize,
    location: &'static str,
    depth: usize,
) -> Result<SettingValue, SkillError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(yaml_err(
            location,
            format!("YAML nesting depth <= {MAX_YAML_NESTING_DEPTH}"),
            format!("YAML nesting depth exceeded {MAX_YAML_NESTING_DEPTH} on line {line_no}"),
        ));
    }
    let clean = strip_inline_comment(raw).trim();
    let Some(inner) = clean.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return Err(yaml_err(
            location,
            "closed inline flow array `[...]`",
            format!("unterminated '[' on line {line_no}"),
        ));
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(SettingValue::Array(Vec::new()));
    }
    let parts = split_flow_items(inner, line_no, location)?;
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        out.push(parse_inline_value(part, line_no, location, depth + 1)?);
    }
    Ok(SettingValue::Array(out))
}

fn parse_flow_object(
    raw: &str,
    line_no: usize,
    location: &'static str,
    depth: usize,
) -> Result<SettingValue, SkillError> {
    if depth > MAX_YAML_NESTING_DEPTH {
        return Err(yaml_err(
            location,
            format!("YAML nesting depth <= {MAX_YAML_NESTING_DEPTH}"),
            format!("YAML nesting depth exceeded {MAX_YAML_NESTING_DEPTH} on line {line_no}"),
        ));
    }
    let clean = strip_inline_comment(raw).trim();
    let Some(inner) = clean.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return Err(yaml_err(
            location,
            "closed inline flow map `{...}`",
            format!("unterminated '{{' on line {line_no}"),
        ));
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return Ok(SettingValue::Object(BTreeMap::new()));
    }
    let parts = split_flow_items(inner, line_no, location)?;
    let mut map = BTreeMap::new();
    for part in parts {
        let (k, v_str) = split_key_value(part.trim(), line_no, location)?;
        if map.contains_key(&k) {
            return Err(yaml_err(
                location,
                format!("unique flow map key `{k}`"),
                format!("duplicate key `{k}` in flow map on line {line_no}"),
            ));
        }
        let val = parse_inline_value(v_str, line_no, location, depth + 1)?;
        map.insert(k, val);
    }
    Ok(SettingValue::Object(map))
}

fn split_flow_items<'a>(
    input: &'a str,
    line_no: usize,
    location: &'static str,
) -> Result<Vec<&'a str>, SkillError> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' {
                i += 2;
                continue;
            }
            if b == q {
                if q == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'[' | b'{' => depth += 1,
                b']' | b'}' => {
                    if depth == 0 {
                        return Err(yaml_err(
                            location,
                            "balanced flow brackets",
                            format!("unexpected closing bracket on line {line_no}"),
                        ));
                    }
                    depth -= 1;
                }
                b',' if depth == 0 => {
                    parts.push(input[start..i].trim());
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if quote.is_some() || depth != 0 {
        return Err(yaml_err(
            location,
            "balanced quotes and brackets in flow collection",
            format!("unterminated flow collection on line {line_no}"),
        ));
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    Ok(parts)
}

fn parse_plain_scalar(s: &str) -> SettingValue {
    match s {
        "" | "null" | "Null" | "NULL" | "~" => SettingValue::Null,
        "true" | "True" | "TRUE" => SettingValue::Bool(true),
        "false" | "False" | "FALSE" => SettingValue::Bool(false),
        _ => {
            if let Ok(n) = s.parse::<i64>() {
                SettingValue::Int(n)
            } else if s.contains('.') {
                if let Ok(f) = s.parse::<f64>() {
                    if f.is_finite() {
                        return SettingValue::Float(f);
                    }
                }
                SettingValue::String(s.to_owned())
            } else {
                SettingValue::String(s.to_owned())
            }
        }
    }
}

fn strip_inline_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' {
                i += 2;
                continue;
            }
            if b == q {
                if q == b'\'' && bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                quote = None;
            }
        } else {
            match b {
                b'"' | b'\'' => quote = Some(b),
                b'#' if i == 0 || bytes[i - 1] == b' ' || bytes[i - 1] == b'\t' => {
                    return &s[..i];
                }
                _ => {}
            }
        }
        i += 1;
    }
    s
}

fn parse_quoted_string(
    input: &str,
    line_no: usize,
    location: &'static str,
) -> Result<(String, usize), SkillError> {
    let bytes = input.as_bytes();
    let quote = bytes[0];
    let mut out = String::new();
    let mut i = 1usize;
    if quote == b'\'' {
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                return Ok((out, i + 1));
            }
            let ch = input[i..].chars().next().ok_or_else(|| {
                yaml_err(
                    location,
                    "closed single-quoted string",
                    format!("unterminated single quote on line {line_no}"),
                )
            })?;
            out.push(ch);
            i += ch.len_utf8();
        }
        return Err(yaml_err(
            location,
            "closed single-quoted string",
            format!("unterminated single quote on line {line_no}"),
        ));
    }

    // Double-quoted string
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i).ok_or_else(|| {
                    yaml_err(
                        location,
                        "valid escape sequence",
                        format!("truncated escape on line {line_no}"),
                    )
                })?;
                i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'0' => out.push('\0'),
                    b'u' => {
                        let hex_bytes = bytes.get(i..i + 4).ok_or_else(|| {
                            yaml_err(
                                location,
                                "4 ASCII hex digits after \\u",
                                format!("truncated \\u escape on line {line_no}"),
                            )
                        })?;
                        if !hex_bytes.iter().all(u8::is_ascii_hexdigit) {
                            return Err(yaml_err(
                                location,
                                "4 ASCII hex digits after \\u",
                                format!("invalid non-ASCII or non-hex \\u escape on line {line_no}"),
                            ));
                        }
                        let hex_str = std::str::from_utf8(hex_bytes).map_err(|_| {
                            yaml_err(
                                location,
                                "4 ASCII hex digits after \\u",
                                format!("invalid UTF-8 in \\u escape on line {line_no}"),
                            )
                        })?;
                        let code = u32::from_str_radix(hex_str, 16).map_err(|_| {
                            yaml_err(
                                location,
                                "valid hex in \\u escape",
                                format!("invalid \\u hex on line {line_no}"),
                            )
                        })?;
                        let ch = char::from_u32(code).ok_or_else(|| {
                            yaml_err(
                                location,
                                "valid Unicode scalar in \\u escape",
                                format!("invalid Unicode scalar on line {line_no}"),
                            )
                        })?;
                        out.push(ch);
                        i += 4;
                    }
                    _ => {
                        return Err(yaml_err(
                            location,
                            "supported double-quote escape",
                            format!("invalid escape sequence on line {line_no}"),
                        ));
                    }
                }
            }
            _ => {
                let ch = input[i..].chars().next().ok_or_else(|| {
                    yaml_err(
                        location,
                        "closed double-quoted string",
                        format!("unterminated double quote on line {line_no}"),
                    )
                })?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Err(yaml_err(
        location,
        "closed double-quoted string",
        format!("unterminated double quote on line {line_no}"),
    ))
}

fn yaml_err(
    location: &'static str,
    expected: impl Into<String>,
    found: impl Into<String>,
) -> SkillError {
    SkillError::invalid_definition(
        expected,
        found,
        location,
        "fix the YAML frontmatter syntax inside the leading `---` block",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_skill_content_parses_full_frontmatter_metadata_and_block_scalars() {
        let raw = "\
---
name: deploy-app
description: >-
  Deploy the workspace service
  safely to staging.
whenToUse: \"When the user asks to deploy\"
disable-model-invocation: yes
user-invocable: true
metadata:
  owner: platform
  retries: 3
  tags: [ops, release]
---

# Deploy Steps
Run checks first.
";
        let parsed = parse_skill_content("/repo/.dsh/skills/deploy/SKILL.md", raw).unwrap();
        assert_eq!(parsed.name, "deploy-app");
        assert_eq!(parsed.description, "Deploy the workspace service safely to staging.");
        assert_eq!(
            parsed.when_to_use.as_deref(),
            Some("When the user asks to deploy")
        );
        assert!(!parsed.invocation.model_invocable);
        assert!(parsed.invocation.user_invocable);
        let meta = parsed.metadata.unwrap();
        assert_eq!(meta.get("owner").and_then(SettingValue::as_str), Some("platform"));
        assert_eq!(meta.get("retries").and_then(SettingValue::as_i64), Some(3));
        assert_eq!(parsed.content, "# Deploy Steps\nRun checks first.");
    }

    #[test]
    fn parse_skill_content_rejects_legacy_invocation_keys_and_malformed_yaml_fail_closed() {
        for legacy in ["disableModelInvocation: true", "modelInvocable: false", "userInvocable: true"] {
            let raw = format!("---\nname: demo\ndescription: ok\n{legacy}\n---\nbody\n");
            let err = parse_skill_content("/p/SKILL.md", &raw).unwrap_err();
            assert_eq!(err.as_str(), "SKILL_INVALID_DEFINITION");
            assert!(err.found.contains("unsupported legacy"));
        }

        // Invalid boolean value fails closed
        let bad_bool = "---\nname: demo\ndescription: ok\ndisable-model-invocation: maybe\n---\nbody\n";
        assert_eq!(
            parse_skill_content("/p/SKILL.md", bad_bool).unwrap_err().as_str(),
            "SKILL_INVALID_DEFINITION"
        );

        // Missing frontmatter fails closed
        assert_eq!(
            parse_skill_content("/p/SKILL.md", "# Just markdown").unwrap_err().as_str(),
            "SKILL_INVALID_DEFINITION"
        );

        // Unclosed quote fails closed
        let unclosed = "---\nname: \"unclosed\ndescription: ok\n---\nbody\n";
        assert_eq!(
            parse_skill_content("/p/SKILL.md", unclosed).unwrap_err().as_str(),
            "SKILL_INVALID_DEFINITION"
        );

        // Non-mapping root (bare list) fails closed
        let list_root = "---\n- item1\n- item2\n---\nbody\n";
        assert_eq!(
            parse_skill_content("/p/SKILL.md", list_root).unwrap_err().as_str(),
            "SKILL_INVALID_DEFINITION"
        );
    }

    #[test]
    fn advisory_a1_unicode_escape_non_ascii_returns_structured_error_without_panic() {
        let non_ascii = "---\nname: demo\ndescription: \"\\u你好\"\n---\nbody\n";
        let err = parse_skill_content("/p/SKILL.md", non_ascii).unwrap_err();
        assert_eq!(err.as_str(), "SKILL_INVALID_DEFINITION");
        assert!(err.found.contains("non-ASCII"));

        let mixed = "---\nname: demo\ndescription: \"\\u00é\"\n---\nbody\n";
        let err2 = parse_skill_content("/p/SKILL.md", mixed).unwrap_err();
        assert_eq!(err2.as_str(), "SKILL_INVALID_DEFINITION");

        let valid = "---\nname: demo\ndescription: \"ok \\u0041\"\n---\nbody\n";
        let parsed = parse_skill_content("/p/SKILL.md", valid).unwrap();
        assert_eq!(parsed.description, "ok A");
    }

    #[test]
    fn advisory_a4_frontmatter_nesting_depth_and_flow_map_duplicate_keys_fail_closed() {
        // Inline flow array exceeding nesting depth limit
        let deep_flow = format!(
            "---\nname: demo\ndescription: ok\nmetadata:\n  nested: {}1{}\n---\nbody\n",
            "[".repeat(MAX_YAML_NESTING_DEPTH + 2),
            "]".repeat(MAX_YAML_NESTING_DEPTH + 2),
        );
        let err = parse_skill_content("/p/SKILL.md", &deep_flow).unwrap_err();
        assert_eq!(err.as_str(), "SKILL_INVALID_DEFINITION");
        assert!(err.found.contains("nesting depth"));

        // Block mapping exceeding nesting depth limit
        let mut deep_block = String::from("---\nname: demo\ndescription: ok\nmetadata:\n");
        for lvl in 1..=(MAX_YAML_NESTING_DEPTH + 2) {
            let spaces = " ".repeat(lvl * 2);
            deep_block.push_str(&format!("{spaces}k{lvl}:\n"));
        }
        deep_block.push_str(&format!("{}leaf: 1\n---\nbody\n", " ".repeat((MAX_YAML_NESTING_DEPTH + 3) * 2)));
        let err_block = parse_skill_content("/p/SKILL.md", &deep_block).unwrap_err();
        assert_eq!(err_block.as_str(), "SKILL_INVALID_DEFINITION");
        assert!(err_block.found.contains("nesting depth"));

        // Inline flow map duplicate key rejected fail-closed
        let dup_flow = "---\nname: demo\ndescription: ok\nmetadata: {a: 1, a: 2}\n---\nbody\n";
        let err_dup = parse_skill_content("/p/SKILL.md", dup_flow).unwrap_err();
        assert_eq!(err_dup.as_str(), "SKILL_INVALID_DEFINITION");
        assert!(err_dup.found.contains("duplicate key `a`"));
    }
}
