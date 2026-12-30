//! `harness-skill` — Pure-`std` skill capability seam & layered registry, filesystem root
//! discovery & `SKILL.md` YAML frontmatter parser, and model-facing `skill` catalog/loader tool
//! pure logic.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/packages/skill/skill/src/error.ts:1-31` (`SKILL_ERROR_CODES`,
//!     `SkillErrorCode`, `SkillError`)
//!   - `upstream/dsh/packages/skill/skill/src/index.ts:24-894` (`isSkillName`, `SkillSource`,
//!     `SkillResourceBase`, `SkillInvocationPolicy`, `SkillSummary`, `SkillCandidate`,
//!     `SkillDefinition`, `SkillRegistration`, `renderSkillContent`, `escapeText`,
//!     `SkillCatalogSnapshot`, `SkillProviderObservation`, `SkillProvider`, `SkillRegistry`)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/discover.ts:1-305` (`scanSkillRoots`,
//!     `.git` project root discovery, bounded response sizing)
//!   - `upstream/dsh/packages/skill/skill-filesystem/src/index.ts:46-337,885-1155`
//!     (`PROJECT_DSH_RANK`..`USER_AGENTS_RANK`, `FileSystemSkillProvider`, `parseFrontmatter`,
//!     `parseSkillContent`, `parseInvocationPolicy`)
//!   - `upstream/dsh/packages/skill/tool-skill/src/index.ts:31-475` (`ToolSkillConfig`,
//!     `SkillCatalogSource`, `renderCatalogMessage`, `renderCatalogUpdate`,
//!     `digestCatalogEntries`, `invokedSkillNames`, `skill` tool pure logic)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` & `AGENTS.md` §4 Invariant #2 (`skill_tool`
//!     defaults `declared_caps = []` for pure in-memory registry lookup, opt-in `[Cap::Fs]` when
//!     backed by filesystem discovery)
//!   - `upstream/blood-guide/effects.txt:5-23` & `AGENTS.md` §4 Invariant #3 (`#![forbid(unsafe_code)]`,
//!     zero direct `std::fs` calls; filesystem discovery routes through injected `harness_fs::FileSystem`)
//!   - `AGENTS.md` §6 (structured five-field `SkillError`, never leaks secrets or raw body text)
//! - **Deferred Scope (updated through `docs/tasks/M2-batch46.yaml`)**:
//!   - Host polling watcher (`SkillWatchManager`, batch39) and Cordis `skills` /
//!     `skill-filesystem` / `fs/observed` assembly (batch46) are implemented in
//!     `harness-skill-host` so `harness-skill` stays `caps = []`.
//!   - Remaining deferred items: `skill-office`, `tool-workspace-dependencies`,
//!     `agent/pre-step` hook wiring, and `exec-host` remote skill discovery.

#![forbid(unsafe_code)]

pub mod error;
pub mod filesystem;
pub mod frontmatter;
pub mod seam;
pub mod tool;

pub use error::{SkillError, SkillErrorCode, SKILL_ERROR_CODES};
pub use filesystem::{
    scan_skill_roots, FileSystemSkillConfig, FileSystemSkillProvider, FileSystemSkillSource,
    SkillDiscoveryEntry, SkillDiscoveryRequest, SkillDiscoveryResult, SkillDiscoveryRootResult,
    SkillDiscoveryRootSpec, CUSTOM_RANK, DISCOVERY_ENTRY_OVERHEAD_UNITS, PROJECT_AGENTS_RANK,
    PROJECT_DSH_RANK, USER_AGENTS_RANK, USER_DSH_RANK,
};
pub use frontmatter::{
    parse_frontmatter, parse_invocation_policy, parse_skill_content, ParsedSkill, RawFrontmatter,
};
pub use seam::{
    escape_text, is_model_invocable, is_skill_name, is_user_invocable, render_skill_content,
    SkillCandidate, SkillCatalogSnapshot, SkillDefinition, SkillInvocationPolicy,
    SkillInvocationSource, SkillLocator, SkillLookupOptions, SkillProvider,
    SkillProviderObservation, SkillRegistration, SkillRegistry, SkillResourceBase, SkillScopeId,
    SkillSource, SkillSummary, SkillViewOptions, BUNDLED_SKILL_RANK,
    DEFAULT_COLLECT_CACHE_ENTRIES, RUNTIME_PROVIDER, RUNTIME_RANK,
};
pub use tool::{
    catalog_description, catalog_source_entries, digest_catalog_entries, execute_skill_load,
    filter_model_visible_skills, filter_user_visible_skills, invoked_skill_names, is_skill_usable,
    located_resource_base, render_catalog_entries, render_catalog_message, render_catalog_update,
    skill_tool, RenderedCatalogMessage, SkillCatalogEntry, SkillCatalogSource, SkillToolContext,
    SkillToolOutput, ToolSkillConfig, DEFAULT_CATALOG_DESCRIPTION_MAX_LENGTH,
    MIN_CATALOG_DESCRIPTION_MAX_LENGTH,
};
