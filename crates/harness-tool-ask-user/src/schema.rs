//! Tool schema generation, argument JSON parsing, timeout/id validation, and service-request
//! translation for `harness-tool-ask-user`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/index.ts:38-105`
//!     (legacy schema + `questions` mapping)
//!   - `upstream/dsh/packages/interaction/tool-ask-user/src/timed.ts:11-23,69-82,106-152`
//!     (`validateTimeout`, `validateQuestionIds`, `questionRequest`, timed schema with `timeout`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/traps.txt:19-28` (bounded JSON parser from `harness-types`, DoS caps
//!     on questions/options/text fields, strict float/integer timeout validation, zero panics)

use std::collections::BTreeSet;

use harness_types::{parse_json_with_limits, JsonErrorKind, JsonLimits, JsonValue};
use harness_user_questions::{AskUserQuestionItem, AskUserQuestionOption};

use crate::error::{ToolAskUserError, ToolAskUserErrorCode};
use crate::types::{
    AskUserToolConfig, AskUserToolMode, ToolAskUserArgs, ToolQuestionInput, ToolQuestionOption,
    ToolSchemaDescriptor, INDEFINITE_TIMEOUT_SECS, LEGACY_DESCRIPTION, MAX_JSON_BYTES,
    MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_OPTIONS_PER_QUESTION, MAX_QUESTIONS_PER_BATCH,
    MAX_TEXT_FIELD_BYTES, MAX_TIMEOUT_SECS, MIN_TIMEOUT_SECS, TIMED_DESCRIPTION,
    TIMED_WAIT_PARAMETER, TOOL_HOST, TOOL_NAME,
};

const ARGS_JSON_LIMITS: JsonLimits = JsonLimits::new(MAX_JSON_DEPTH, MAX_JSON_NODES, MAX_JSON_BYTES);

/// Validate an integer timeout in seconds: `-1` or `1..=2_147_483` (`timed.ts:11-15`).
pub fn validate_timeout_secs(timeout: i64) -> Result<i64, ToolAskUserError> {
    if timeout != INDEFINITE_TIMEOUT_SECS
        && !(MIN_TIMEOUT_SECS..=MAX_TIMEOUT_SECS).contains(&timeout)
    {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "timeout must be -1 or a positive integer up to 2147483 seconds",
            format!("-1 or integer in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}"),
            format!("{timeout}"),
            "harness-tool-ask-user::schema::validate_timeout_secs (timed.ts:11)",
            "supply timeout = -1 or an integer in 1..=2147483 seconds",
        ));
    }
    Ok(timeout)
}

/// Validate a raw JS-number timeout in seconds (rejects fractional, `0`, `< -1`, `> 2_147_483`,
/// `NaN`, and infinities, `timed.ts:11-15`, `tool-ask-user.spec.ts:593`).
pub fn validate_timeout_f64(timeout: f64) -> Result<i64, ToolAskUserError> {
    let location = "harness-tool-ask-user::schema::validate_timeout_f64 (timed.ts:11)";
    if !timeout.is_finite() || timeout.fract() != 0.0 {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "timeout must be -1 or a positive integer up to 2147483 seconds",
            format!("-1 or finite integer in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}"),
            "non-integer or non-finite timeout",
            location,
            "supply an integer timeout in seconds",
        ));
    }
    if timeout < (INDEFINITE_TIMEOUT_SECS as f64) || timeout > (MAX_TIMEOUT_SECS as f64) {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "timeout must be -1 or a positive integer up to 2147483 seconds",
            format!("-1 or integer in {MIN_TIMEOUT_SECS}..={MAX_TIMEOUT_SECS}"),
            "out-of-range timeout",
            location,
            "supply timeout = -1 or an integer in 1..=2147483 seconds",
        ));
    }
    validate_timeout_secs(timeout as i64)
}

/// Reject duplicate question IDs within a single timed call (`timed.ts:17-23`).
pub fn validate_question_ids(questions: &[ToolQuestionInput]) -> Result<(), ToolAskUserError> {
    let location = "harness-tool-ask-user::schema::validate_question_ids (timed.ts:17)";
    let mut ids = BTreeSet::new();
    for q in questions {
        if !ids.insert(q.id.as_str()) {
            return Err(ToolAskUserError::new(
                ToolAskUserErrorCode::InvalidArgs,
                format!(
                    "question id {} must be unique within this call",
                    harness_types::json_escape(&q.id)
                ),
                "unique question ids within call",
                "duplicate question id",
                location,
                "assign a distinct id to each question in the batch",
            ));
        }
    }
    Ok(())
}

/// Build the exact model-facing tool schema descriptor for `legacy` or `timed` mode
/// (`index.ts:38-76`, `timed.ts:106-152`).
pub fn build_tool_schema(
    config: &AskUserToolConfig,
) -> Result<ToolSchemaDescriptor, ToolAskUserError> {
    let is_timed = config.mode == AskUserToolMode::Timed;
    let default_timeout = if is_timed {
        validate_timeout_secs(config.timeout_secs)?
    } else {
        config.timeout_secs
    };

    let option_properties = JsonValue::object([
        (
            "label",
            JsonValue::object([
                ("type", JsonValue::String("string".to_owned())),
                (
                    "description",
                    JsonValue::String("Short user-facing option label.".to_owned()),
                ),
            ]),
        ),
        (
            "description",
            JsonValue::object([
                ("type", JsonValue::String("string".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "One sentence explaining the tradeoff or impact.".to_owned(),
                    ),
                ),
            ]),
        ),
    ]);

    let question_properties = JsonValue::object([
        (
            "id",
            JsonValue::object([
                ("type", JsonValue::String("string".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Stable id for this question; echoed in the answer.".to_owned(),
                    ),
                ),
            ]),
        ),
        (
            "question",
            JsonValue::object([
                ("type", JsonValue::String("string".to_owned())),
                (
                    "description",
                    JsonValue::String("The specific question to ask the user.".to_owned()),
                ),
            ]),
        ),
        (
            "header",
            JsonValue::object([
                ("type", JsonValue::String("string".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Optional short heading for the question, such as \"Confirm\" or \"Choose Mode\"."
                            .to_owned(),
                    ),
                ),
            ]),
        ),
        (
            "options",
            JsonValue::object([
                ("type", JsonValue::String("array".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Optional choices to show the user. If you recommend one, put it first and append \"(Recommended)\" to that label."
                            .to_owned(),
                    ),
                ),
                (
                    "items",
                    JsonValue::object([
                        ("type", JsonValue::String("object".to_owned())),
                        ("additionalProperties", JsonValue::Bool(true)),
                        ("properties", option_properties),
                        (
                            "required",
                            JsonValue::Array(vec![JsonValue::String("label".to_owned())]),
                        ),
                    ]),
                ),
            ]),
        ),
        (
            "multi_select",
            JsonValue::object([
                ("type", JsonValue::String("boolean".to_owned())),
                (
                    "description",
                    JsonValue::String(
                        "Whether the user may select more than one option. Defaults to false."
                            .to_owned(),
                    ),
                ),
            ]),
        ),
    ]);

    let questions_desc = if is_timed {
        "Questions to ask the user."
    } else {
        "Questions to ask the user before continuing."
    };

    let mut top_props = vec![(
        "questions".to_owned(),
        JsonValue::object([
            ("type", JsonValue::String("array".to_owned())),
            ("description", JsonValue::String(questions_desc.to_owned())),
            (
                "items",
                JsonValue::object([
                    ("type", JsonValue::String("object".to_owned())),
                    ("additionalProperties", JsonValue::Bool(true)),
                    ("properties", question_properties),
                    (
                        "required",
                        JsonValue::Array(vec![
                            JsonValue::String("id".to_owned()),
                            JsonValue::String("question".to_owned()),
                        ]),
                    ),
                ]),
            ),
        ]),
    )];

    if is_timed {
        top_props.push((
            TIMED_WAIT_PARAMETER.to_owned(),
            JsonValue::object([
                ("type", JsonValue::String("integer".to_owned())),
                (
                    "description",
                    JsonValue::String(format!(
                        "Wait seconds for the entire batch (default {default_timeout}); omit unless the user specifies a duration. Use -1 only when an answer is required before proceeding."
                    )),
                ),
            ]),
        ));
    }

    let parameters = JsonValue::object([
        ("type", JsonValue::String("object".to_owned())),
        ("properties", JsonValue::object(top_props)),
        (
            "required",
            JsonValue::Array(vec![JsonValue::String("questions".to_owned())]),
        ),
    ]);

    Ok(ToolSchemaDescriptor {
        name: TOOL_NAME,
        host: TOOL_HOST,
        description: if is_timed {
            TIMED_DESCRIPTION.to_owned()
        } else {
            LEGACY_DESCRIPTION.to_owned()
        },
        parameters,
    })
}

/// Parse and structurally validate raw JSON tool arguments (`index.ts:43-76`, `timed.ts:112-151`).
pub fn parse_tool_args_json(raw: &str) -> Result<ToolAskUserArgs, ToolAskUserError> {
    let location = "harness-tool-ask-user::schema::parse_tool_args_json";
    let parsed = parse_json_with_limits(raw, ARGS_JSON_LIMITS).map_err(|err| {
        let code = match err.kind {
            JsonErrorKind::ByteLimitExceeded { .. }
            | JsonErrorKind::DepthLimitExceeded { .. }
            | JsonErrorKind::NodeLimitExceeded { .. } => ToolAskUserErrorCode::LimitExceeded,
            JsonErrorKind::Syntax { .. }
            | JsonErrorKind::DuplicateKey { .. }
            | JsonErrorKind::NonFiniteFloat => {
                ToolAskUserErrorCode::InvalidArgs
            }
        };
        ToolAskUserError::new(code, err.message, err.expected, err.found, location, err.fix_hint)
    })?;

    let Some(obj) = parsed.as_object() else {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "ask_user_question arguments must be a JSON object",
            "JSON object",
            parsed.kind_name(),
            location,
            "pass a JSON object with a required `questions` array",
        ));
    };

    let Some(questions_val) = obj.get("questions") else {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "missing required `questions` array",
            "required `questions` array",
            "missing field",
            location,
            "include a `questions` array in tool arguments",
        ));
    };
    let Some(questions_arr) = questions_val.as_array() else {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            "`questions` must be an array",
            "JSON array",
            questions_val.kind_name(),
            location,
            "supply `questions` as an array of question objects",
        ));
    };
    if questions_arr.len() > MAX_QUESTIONS_PER_BATCH {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::LimitExceeded,
            "questions batch exceeds MAX_QUESTIONS_PER_BATCH",
            format!("<= {MAX_QUESTIONS_PER_BATCH} questions"),
            format!("{} questions", questions_arr.len()),
            location,
            "reduce the number of questions in one tool call",
        ));
    }

    let mut questions = Vec::with_capacity(questions_arr.len());
    for item in questions_arr {
        let Some(qobj) = item.as_object() else {
            return Err(ToolAskUserError::new(
                ToolAskUserErrorCode::InvalidArgs,
                "each question entry must be an object",
                "JSON object",
                item.kind_name(),
                location,
                "supply objects with `id` and `question` strings",
            ));
        };
        let id = require_bounded_str(qobj.get("id"), "id", location)?;
        let question = require_bounded_str(qobj.get("question"), "question", location)?;
        let header = optional_bounded_str(qobj.get("header"), "header", location)?;
        let multi_select = match qobj.get("multi_select") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Bool(b)) => Some(*b),
            Some(other) => {
                return Err(ToolAskUserError::new(
                    ToolAskUserErrorCode::InvalidArgs,
                    "`multi_select` must be a boolean",
                    "boolean",
                    other.kind_name(),
                    location,
                    "omit `multi_select` or pass true/false",
                ));
            }
        };
        let options = match qobj.get("options") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::Array(arr)) => {
                if arr.len() > MAX_OPTIONS_PER_QUESTION {
                    return Err(ToolAskUserError::new(
                        ToolAskUserErrorCode::LimitExceeded,
                        "question options exceed MAX_OPTIONS_PER_QUESTION",
                        format!("<= {MAX_OPTIONS_PER_QUESTION} options"),
                        format!("{} options", arr.len()),
                        location,
                        "reduce option count per question",
                    ));
                }
                let mut opts = Vec::with_capacity(arr.len());
                for opt_val in arr {
                    let Some(opt_obj) = opt_val.as_object() else {
                        return Err(ToolAskUserError::new(
                            ToolAskUserErrorCode::InvalidArgs,
                            "each option entry must be an object",
                            "JSON object",
                            opt_val.kind_name(),
                            location,
                            "supply option objects with a `label` string",
                        ));
                    };
                    let label = require_bounded_str(opt_obj.get("label"), "label", location)?;
                    let description =
                        optional_bounded_str(opt_obj.get("description"), "description", location)?;
                    opts.push(ToolQuestionOption { label, description });
                }
                Some(opts)
            }
            Some(other) => {
                return Err(ToolAskUserError::new(
                    ToolAskUserErrorCode::InvalidArgs,
                    "`options` must be an array",
                    "JSON array",
                    other.kind_name(),
                    location,
                    "omit `options` or supply an array of option objects",
                ));
            }
        };

        questions.push(ToolQuestionInput {
            id,
            question,
            header,
            options,
            multi_select,
        });
    }

    let timeout_secs = match obj.get(TIMED_WAIT_PARAMETER) {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Int(n)) => Some(validate_timeout_secs(*n)?),
        Some(JsonValue::Float(f)) => Some(validate_timeout_f64(*f)?),
        Some(other) => {
            return Err(ToolAskUserError::new(
                ToolAskUserErrorCode::InvalidArgs,
                "timeout must be -1 or a positive integer up to 2147483 seconds",
                "integer",
                other.kind_name(),
                location,
                "supply an integer `timeout` in seconds",
            ));
        }
    };

    Ok(ToolAskUserArgs {
        questions,
        timeout_secs,
    })
}

/// Translate model-schema questions into [`AskUserQuestionItem`] values (`index.ts:98-104`,
/// `timed.ts:69-82`).
pub fn to_service_questions(questions: &[ToolQuestionInput]) -> Vec<AskUserQuestionItem> {
    questions
        .iter()
        .map(|q| AskUserQuestionItem {
            id: q.id.clone(),
            question: q.question.clone(),
            detail: None,
            header: q.header.clone(),
            options: q.options.as_ref().map(|opts| {
                opts.iter()
                    .map(|o| AskUserQuestionOption {
                        label: o.label.clone(),
                        description: o.description.clone(),
                    })
                    .collect()
            }),
            multi_select: q.multi_select,
            intent: None,
        })
        .collect()
}

fn require_bounded_str(
    val: Option<&JsonValue>,
    field: &'static str,
    location: &'static str,
) -> Result<String, ToolAskUserError> {
    let Some(v) = val else {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            format!("missing required string field `{field}`"),
            format!("required string `{field}`"),
            "missing field",
            location,
            "include all required question/option string fields",
        ));
    };
    let Some(s) = v.as_str() else {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::InvalidArgs,
            format!("field `{field}` must be a string"),
            "string",
            v.kind_name(),
            location,
            "supply a JSON string",
        ));
    };
    if s.len() > MAX_TEXT_FIELD_BYTES {
        return Err(ToolAskUserError::new(
            ToolAskUserErrorCode::LimitExceeded,
            format!("field `{field}` exceeds MAX_TEXT_FIELD_BYTES"),
            format!("<= {MAX_TEXT_FIELD_BYTES} bytes"),
            format!("{} bytes", s.len()),
            location,
            "shorten oversized text field",
        ));
    }
    Ok(s.to_owned())
}

fn optional_bounded_str(
    val: Option<&JsonValue>,
    field: &'static str,
    location: &'static str,
) -> Result<Option<String>, ToolAskUserError> {
    match val {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => require_bounded_str(Some(v), field, location).map(Some),
    }
}
