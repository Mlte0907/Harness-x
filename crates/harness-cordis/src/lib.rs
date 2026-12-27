//! `harness-cordis` — Cordis semantic subset runtime for HarnessX: context tree, typed service
//! registry, plugin dependency injection, fiber lifecycle state machine, reversible effects,
//! typed event bus (`emit` / `serial` / `bail` / `waterfall`), and deny-by-default `HostCaps`
//! capability gating.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/index.ts` (public export surface — full subset matrix below
//!     and in `docs/cordis-subset.md`)
//!   - `upstream/dsh/vendor/cordis/src/context.ts` (`Namespace`, `Context`: root/child, `extend`,
//!     `isolate`, `intercept`)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts` (`locate`, `ReflectService`: `provide`, `get`,
//!     `set`, `namespace`, `Impl`)
//!   - `upstream/dsh/vendor/cordis/src/service.ts` (`Service` base trait, `check` predicate)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts` (`Inject`, `Plugin`, `RegistryService`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts` (`FiberState`, `Fiber`, `CordisError`, `Disposable`,
//!     `Effect`, `EffectMeta`, `runDisposable`)
//!   - `upstream/dsh/vendor/cordis/src/events.ts` (`DispatchMode`, `isBailed`, `EventOptions`,
//!     `EventsService`, built-in lifecycle events)
//!   - `upstream/dsh/vendor/cordis/src/utils.ts` (`DisposableList`, `normalizeServiceName`)
//!   - `upstream/dsh/vendor/loader/src/index.ts` & `config/{entry,group,tree,utils}.ts` (`Loader`,
//!     `Entry`, `EntryGroup`, `EntryTree.sep`, static entry validation & inject merging)
//!   - `upstream/dsh/packages/preset/agent-preset/src/index.ts` &
//!     `packages/preset/agent-preset-registry/src/{definition,types,preset,index}.ts`
//!     (`PresetDefinition`, `entry_list_problem`, `AgentPresetRegistry`, `AgentPresetRow`,
//!     `AgentPresetRoster`, `no-default`/`not-found`/`invalid` selection semantics, M1-001 `Loader::plan` bridge)
//!   - `upstream/dsh/packages/bundle/base/src/index.ts` (bundle carries no runtime API; patch YAML
//!     layer deferred)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, explicit `Grant`)
//!   - `upstream/blood-guide/effects.txt:5-63` (`needs`/`provide`, LIFO `defer`/`errdefer`)
//!   - `upstream/blood-guide/ownership.txt:42-48` (linear resource explicit consumption)
//!   - `upstream/blood-guide/style.txt:36-46` (enum state machine making invalid states unrepresentable)
//!   - `docs/blood-design.md` §1, §2, §4, §7 & `AGENTS.md` §4 Invariants #1–#4
//! - **Own design (`own-design`)**:
//!   - Static Rust typed service registry (`Arc<dyn Any + Send + Sync>` + `type_name` diagnostics)
//!     replacing TypeScript `Proxy` / `ReflectService.handler` dynamic property traps.
//!   - Arena-style `CordisRuntime` separating scope tree (`ScopeId`), fiber ownership (`FiberId`),
//!     and capability authority (`CapabilityGate`), with strict lock-free callback execution.
//!   - `GatedHostCaps` bridging `harness-caps` into plugin contexts so plugins without an approved
//!     `Grant` start at `caps = []` and cannot obtain `HostCaps` (Invariant #2).
//!   - Strict synchronous missing-dependency rejection at `ctx.plugin()` mount time (no silent
//!     degradation) and synchronous `Event` trait dispatch omitting `parallel` (not faked).
//!
//! # Cordis Export Surface Subset Summary (`upstream/dsh/vendor/cordis/src/index.ts`)
//! Complete item-by-item disposition table lives in [`docs/cordis-subset.md`]:
//! - `./context.ts`: `Context`, `Namespace`, `extend`/`child`, `isolate`, `intercept` — **已移植 / 子集简化** (`Context.is` cross-realm symbol brand **暂不移植**: Rust static type).
//! - `./reflect.ts`: `locate`, `ReflectService` (`provide`/`get`/`set`/`namespace`), `Impl` -> `ServiceMeta` — **已移植 / 子集简化** (JS `Proxy` handler, `accessor`, `mixin`, `trace`, `bind`, `notify` reactive async reload **暂不移植**).
//! - `./service.ts`: `Service` trait (`name`, `check`), intercept resolution — **子集简化** (JS prototype/callable/`Symbol.hasInstance` **暂不移植**).
//! - `./registry.ts`: `Inject`, `Inject::resolve`, `Plugin`, `FnPlugin`, `RegistryService` (`size`/`has`/`get`/`delete`/`plugin`/`inject`) — **已移植 / 子集简化** (TC39 `@Inject` decorators, `Plugin.Constructor`, `Plugin.Transform` schema **暂不移植**).
//! - `./fiber.ts`: `FiberState`, `FiberHandle`, `Disposable`, `EffectScope`, `EffectMeta`, `run_disposable`, `CordisError` -> `HarnessError` — **已移植 / 子集简化** (async `signal`/`task`/`await`/`inertia`, `ValidationError`/`resolveConfig`/`update` volatile config **暂不移植**).
//! - `./events.ts`: `DispatchMode` (`emit`/`serial`/`bail`/`waterfall`), `is_bailed`, `EventOptions`, `EventsService`, built-in `StatusEvent`/`PluginEvent`/`ServiceEvent` — **子集简化** (`parallel` async mode **暂不移植**, recorded in `known_differences`).
//! - `./utils.ts`: `normalize_service_name`, `DisposableList` — **已移植** (JS proxy/stack helpers `symbols`, `getTraceable`, `withProps`, `createCallable`, `composeError`, `buildOuterStack`, `isConstructor`, `joinPrototype`, `isObject`, `getPropertyDescriptor` **暂不移植**).
//! - `./logger.ts`: `Logger` / `LoggerService` — **暂不移植** (M0 pure-std subset; structured logging handled by `harness-log` & future logger crate).
//! - `@deepseek-ai/cosmokit` (`Volatile`, `VolatileSnapshot`): **暂不移植** (deferred to M1 preset/config composition).

pub mod context;
pub mod events;
pub mod fiber;
pub mod loader;
pub mod preset;
pub mod reflect;
pub mod registry;
mod runtime;
pub mod service;
pub mod utils;

pub use context::{Context, GatedHostCaps, Namespace, ScopeId, ScopeLabel};
pub use events::{
    is_bailed, Bailable, DispatchMode, Event, EventOptions, EventsService, PluginEvent,
    PluginLifecycle, ServiceChange, ServiceEvent, StatusChange, StatusEvent,
};
pub use fiber::{
    run_disposable, run_disposables_reverse, Disposable, EffectMeta, EffectScope, FiberHandle,
    FiberId, FiberState,
};
pub use loader::{Entry, EntryGroup, EntryNode, Loader, ENTRY_ID_SEP};
pub use preset::{
    entry_list_problem, to_entry_group, AgentPreset, AgentPresetConfig, AgentPresetRegistry,
    AgentPresetRegistryConfig, AgentPresetRoster, AgentPresetRow, EntryListProblem,
    PresetDefinition, PresetEntryRow, PresetValue, ERR_PRESET_INVALID, ERR_PRESET_NOT_FOUND,
    ERR_PRESET_NO_DEFAULT,
};
pub use reflect::{locate, ReflectService};
pub use registry::{FnPlugin, Inject, Plugin, PluginRuntimeInfo, RegistryService};
pub use service::{Service, ServiceMeta};
pub use utils::normalize_service_name;
