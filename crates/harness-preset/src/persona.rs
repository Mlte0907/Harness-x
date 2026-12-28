//! Pure configuration validation and section-registration planning for `@deepseek-ai/dsh-persona`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/preset/persona/src/index.ts:12-67`
//!     (`PERSONA_PREFIX_SECTION`, `PERSONA_SUFFIX_SECTION`, `name = 'persona'`,
//!     `inject = ['systemPrompt']`, `Config` schema defaults, `apply` section
//!     registration & `suppressRuntimeContext` decision)
//! - **Cross-crate alignment**:
//!   - Reuses [`PERSONA_PREFIX_SECTION`], [`PERSONA_SUFFIX_SECTION`], [`section_order`],
//!     and [`MAX_TEXT_BYTES`] from `harness-system-prompt`.
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (pure decision projection, zero live service mutation)
//!   - `upstream/blood-guide/traps.txt:19-28` (Bar v2 text byte caps; persona prose never enters
//!     `Debug` or error diagnostics — lengths only)

use std::fmt;

use harness_system_prompt::{
    section_order, MAX_TEXT_BYTES, PERSONA_PREFIX_SECTION, PERSONA_SUFFIX_SECTION,
};

use crate::{check_bytes, PresetError, PresetErrorCode};

/// Cordis plugin name for the persona row (`persona/src/index.ts:15`).
pub const PERSONA_PLUGIN_NAME: &str = "persona";

/// Service injection list for the persona row (`persona/src/index.ts:18`).
pub const PERSONA_INJECT: [&str; 1] = ["systemPrompt"];

/// Central section-order key for the persona prefix (`persona/src/index.ts:55`).
pub const PERSONA_PREFIX_ORDER_KEY: &str = "DEPLOYMENT_PERSONA_PREFIX";

/// Central section-order key for the persona suffix (`persona/src/index.ts:61`).
pub const PERSONA_SUFFIX_ORDER_KEY: &str = "DEPLOYMENT_PERSONA_SUFFIX";

/// Bar v2 cap on persona prefix or suffix template bytes (aligned with `harness-system-prompt`).
pub const MAX_PERSONA_TEXT_BYTES: usize = MAX_TEXT_BYTES;

/// Unvalidated persona configuration input mirroring `Config` schema fields
/// (`persona/src/index.ts:21-46`).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PersonaConfigInput {
    /// Required persona prefix template (`z.string().required()`, `persona/src/index.ts:42`).
    pub prefix: Option<String>,
    /// Optional persona suffix template (defaults to `""`, `persona/src/index.ts:43`).
    pub suffix: Option<String>,
    /// Make prefix the complete system prompt (defaults to `false`, `persona/src/index.ts:44`).
    pub complete: Option<bool>,
    /// Include dynamic runtime-context snapshots (defaults to `true`, `persona/src/index.ts:45`).
    pub include_runtime_context: Option<bool>,
}

impl PersonaConfigInput {
    /// Create a config input with the required `prefix` set and all optional fields defaulted.
    pub fn with_prefix(prefix: impl Into<String>) -> Self {
        Self {
            prefix: Some(prefix.into()),
            suffix: None,
            complete: None,
            include_runtime_context: None,
        }
    }

    /// Set the optional suffix template.
    pub fn with_suffix(mut self, suffix: impl Into<String>) -> Self {
        self.suffix = Some(suffix.into());
        self
    }

    /// Set the optional `complete` policy.
    pub fn with_complete(mut self, complete: bool) -> Self {
        self.complete = Some(complete);
        self
    }

    /// Set the optional `includeRuntimeContext` policy.
    pub fn with_include_runtime_context(mut self, include: bool) -> Self {
        self.include_runtime_context = Some(include);
        self
    }
}

impl fmt::Debug for PersonaConfigInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonaConfigInput")
            .field("prefix_len", &self.prefix.as_ref().map(String::len))
            .field("suffix_len", &self.suffix.as_ref().map(String::len))
            .field("complete", &self.complete)
            .field("include_runtime_context", &self.include_runtime_context)
            .finish()
    }
}

/// Validated persona configuration with upstream defaults resolved
/// (`persona/src/index.ts:41-46`).
#[derive(Clone, PartialEq, Eq)]
pub struct PersonaConfig {
    /// Persona prefix template rendered as `deployment:persona-prefix`.
    pub prefix: String,
    /// Persona suffix template rendered as `deployment:persona-suffix` (default `""`).
    pub suffix: String,
    /// Whether the prefix acts as the complete system prompt (default `false`).
    pub complete: bool,
    /// Whether dynamic runtime-context snapshots stay enabled (default `true`).
    pub include_runtime_context: bool,
}

impl PersonaConfig {
    /// Resolve defaults and enforce Bar v2 byte limits on [`PersonaConfigInput`]
    /// (`persona/src/index.ts:41-46`).
    ///
    /// Rejects `prefix == None` (required by `z.string().required()`); empty string
    /// `Some("")` is accepted per `persona/src/index.ts:25`.
    pub fn resolve(input: PersonaConfigInput) -> Result<Self, PresetError> {
        const LOC: &str = "harness-preset::persona::PersonaConfig::resolve (persona/src/index.ts:41-46)";
        let prefix = input.prefix.ok_or_else(|| {
            PresetError::new(
                PresetErrorCode::MissingRequiredField,
                "required persona config field `prefix`",
                "prefix=None",
                LOC,
            )
        })?;
        check_bytes("persona_prefix", prefix.len(), MAX_PERSONA_TEXT_BYTES, LOC)?;
        let suffix = input.suffix.unwrap_or_default();
        check_bytes("persona_suffix", suffix.len(), MAX_PERSONA_TEXT_BYTES, LOC)?;
        Ok(Self {
            prefix,
            suffix,
            complete: input.complete.unwrap_or(false),
            include_runtime_context: input.include_runtime_context.unwrap_or(true),
        })
    }
}

impl fmt::Debug for PersonaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonaConfig")
            .field("prefix_len", &self.prefix.len())
            .field("suffix_len", &self.suffix.len())
            .field("complete", &self.complete)
            .field("include_runtime_context", &self.include_runtime_context)
            .finish()
    }
}

/// One planned `ctx.systemPrompt.section(...)` registration produced by `persona::apply`
/// (`persona/src/index.ts:53-64`).
#[derive(Clone, PartialEq, Eq)]
pub struct PersonaSectionPlan {
    /// Section name (`PERSONA_PREFIX_SECTION` or `PERSONA_SUFFIX_SECTION`).
    pub name: &'static str,
    /// Central `SECTION_ORDERS` key (`DEPLOYMENT_PERSONA_PREFIX` or `DEPLOYMENT_PERSONA_SUFFIX`).
    pub order_key: &'static str,
    /// Numeric section order resolved from `harness_system_prompt::section_order`.
    pub order: i32,
    /// Persona template text.
    pub text: String,
    /// `Some(complete)` for prefix section (`persona/src/index.ts:57`), `None` for suffix.
    pub complete: Option<bool>,
}

impl fmt::Debug for PersonaSectionPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonaSectionPlan")
            .field("name", &self.name)
            .field("order_key", &self.order_key)
            .field("order", &self.order)
            .field("text_len", &self.text.len())
            .field("complete", &self.complete)
            .finish()
    }
}

/// Pure decision projection of `persona.apply(ctx, config)`
/// (`persona/src/index.ts:52-67`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaApplyPlan {
    /// Planned `deployment:persona-prefix` section registration.
    pub prefix_section: PersonaSectionPlan,
    /// Planned `deployment:persona-suffix` section registration.
    pub suffix_section: PersonaSectionPlan,
    /// Whether `ctx.systemPrompt.suppressRuntimeContext()` should be invoked
    /// (true ONLY when `include_runtime_context == false`, `persona/src/index.ts:65`).
    pub suppress_runtime_context: bool,
}

/// Project a validated [`PersonaConfig`] into the exact system-prompt registration plan
/// (`persona/src/index.ts:52-67`).
pub fn plan_persona_apply(config: &PersonaConfig) -> Result<PersonaApplyPlan, PresetError> {
    const LOC: &str = "harness-preset::persona::plan_persona_apply (persona/src/index.ts:52-67)";
    check_bytes("persona_prefix", config.prefix.len(), MAX_PERSONA_TEXT_BYTES, LOC)?;
    check_bytes("persona_suffix", config.suffix.len(), MAX_PERSONA_TEXT_BYTES, LOC)?;

    let prefix_order = section_order(PERSONA_PREFIX_ORDER_KEY).map_err(|_| {
        PresetError::new(
            PresetErrorCode::UnknownOrderKey,
            "known SECTION_ORDERS key DEPLOYMENT_PERSONA_PREFIX",
            "missing central order key",
            LOC,
        )
    })?;
    let suffix_order = section_order(PERSONA_SUFFIX_ORDER_KEY).map_err(|_| {
        PresetError::new(
            PresetErrorCode::UnknownOrderKey,
            "known SECTION_ORDERS key DEPLOYMENT_PERSONA_SUFFIX",
            "missing central order key",
            LOC,
        )
    })?;

    Ok(PersonaApplyPlan {
        prefix_section: PersonaSectionPlan {
            name: PERSONA_PREFIX_SECTION,
            order_key: PERSONA_PREFIX_ORDER_KEY,
            order: prefix_order,
            text: config.prefix.clone(),
            complete: Some(config.complete),
        },
        suffix_section: PersonaSectionPlan {
            name: PERSONA_SUFFIX_SECTION,
            order_key: PERSONA_SUFFIX_ORDER_KEY,
            order: suffix_order,
            text: config.suffix.clone(),
            complete: None,
        },
        suppress_runtime_context: !config.include_runtime_context,
    })
}

/// Resolve [`PersonaConfigInput`] and produce its [`PersonaApplyPlan`] in one step.
pub fn plan_persona_apply_from_input(
    input: PersonaConfigInput,
) -> Result<PersonaApplyPlan, PresetError> {
    let config = PersonaConfig::resolve(input)?;
    plan_persona_apply(&config)
}
