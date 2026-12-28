//! `harness-config` — Bounded YAML 1.2 parser for `cordis.yml` / `cordis.patch.yml`,
//! multi-layer patch composition, injected `cordis:include` expansion with cycle detection,
//! explicit `!!js` refusal, and `harness-cordis` `PresetDefinition` / `EntryGroup` / `Loader::plan`
//! bridge.
//!
//! This crate is the **sole** workspace member depending on `yaml-rust2`; `harness-core`,
//! `harness-caps`, `harness-types`, and `harness-log` remain zero-external-dependency pure `std`.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/include/src/index.ts:24-127,264-370` (`parseEntryYaml`, `!!js` tag
//!     identification, unresolved alias rejection, `Include` entry expansion)
//!   - `upstream/dsh/vendor/include/src/patch.ts:5-184` (`PatchOptions`, `applyPatches` /
//!     `applyEntryPatches` id-targeted overrides, `insert` lists, nested group handling, warnings)
//!   - `upstream/dsh/packages/bundle/base/cordis.patch.yml` (real base bundle patch structure)
//!   - `upstream/dsh/packages/bundle/headless/cordis.patch.yml` (real overlay patch structure)
//!   - `upstream/dsh/packages/bundle/sdk-preset/presets/standard.patch.yml` (`@deepseek-ai/dsh-agent-preset`
//!     row structure with nested `cordis:group` entries)
//!   - `upstream/dsh/packages/boot/app-boot/src/profile.ts:841-855` (`composeEntries`)
//!   - `upstream/dsh/packages/preset/agent-preset-registry/src/definition.ts:4-39` (`PresetDefinition`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (zero ambient filesystem I/O: `cordis:include`
//!     reads exclusively through an injected `ConfigReader` / `FsCap`, Invariant #3)
//!   - `upstream/blood-guide/packages.txt:15-30` (parsed entries always start with
//!     `declared_caps = []` and `grants = []`; YAML config never grants ambient caps, Invariant #2)
//!   - `AGENTS.md` §6 (structured five-field `HarnessError` diagnostics with source line/column)
//! - **Own design (`own-design`)**:
//!   - Event-level bounded `yaml-rust2` loader enforcing `max_bytes` (1 MiB), `max_depth` (64),
//!     `max_aliases` (64), and `max_expanded_nodes` (65,536) *during* parsing to prevent alias
//!     fan-out / DoS bombs before materialization.
//!   - Explicit structured rejection of `!!js` tagged expressions (no embedded JS evaluator in
//!     the Rust static config loader; recorded in `docs/tasks/M1.5-batch1.yaml` `known_differences`).
//!   - Deterministic `cordis:include` expansion with `SafePath` confinement and cycle detection.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod include;
pub mod patch;
pub mod yaml_safe;

pub use bridge::{
    entries_to_preset_rows, extract_agent_presets, to_entry_group, to_preset_definition,
};
pub use include::{
    expand_includes, load_and_expand, ConfigReader, FsCapConfigReader, MemoryConfigReader,
    MAX_INCLUDE_DEPTH, MAX_TOTAL_EXPANDED_ENTRIES, MAX_TOTAL_INCLUDES,
};
pub use patch::{
    apply_entry_patches, parse_entries_yaml, parse_patches_yaml, ConfigEntry,
    PatchCompositionResult, PatchOp, PatchWarning,
};
pub use yaml_safe::{
    parse_yaml_bounded, ConfigValue, YamlLimits, DEFAULT_MAX_ALIASES, DEFAULT_MAX_BYTES,
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_EXPANDED_NODES,
};
