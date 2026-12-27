//! Plugin registry, `Inject` dependency declarations, and deny-by-default plugin mounting.
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/registry.ts:19-89` (`Inject`, `Inject.resolve`)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts:92-145` (`Plugin`, `Plugin.Base`, `Plugin.Function`,
//!     `Plugin.Object`, `Plugin.Runtime`)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts:195-336` (`RegistryService`: `size`, `has`,
//!     `get`, `delete`, `inject`, `plugin`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/packages.txt:15-30` (`caps = []` deny-by-default, explicit `Grant`)
//!   - `docs/blood-design.md` §1 & `AGENTS.md` §4 Invariant #2 (unapproved plugins start with `caps = []`)
//! - **Own design (`own-design`)**:
//!   - Rust `Plugin` trait + `FnPlugin` builder replace JS's union of Function/Constructor/Object
//!     and TC39 `@Inject` class/method decorators.
//!   - Strict synchronous dependency verification at mount time: missing `Inject` dependencies
//!     reject activation immediately with a structured `HarnessError { code: ErrorCode::NotFound, .. }`
//!     instead of leaving the plugin silently pending (per M0-005 acceptance).

use std::collections::BTreeMap;
use std::sync::Arc;

use harness_caps::{Cap, Grant};
use harness_types::HarnessError;

use crate::context::Context;
use crate::fiber::{FiberHandle, FiberId};
use crate::utils::normalize_service_name;

/// Service dependency declaration accepted by Cordis plugins.
///
/// Mirrors `type Inject` & `namespace Inject` (`upstream/dsh/vendor/cordis/src/registry.ts:19,60`).
/// Supports both array-style required service lists and map-style service -> intercept metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inject {
    deps: BTreeMap<String, Option<String>>,
}

impl Inject {
    /// Empty dependency declaration (plugin requires no services).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Array-form dependency declaration: required services without intercept config
    /// (`upstream/dsh/vendor/cordis/src/registry.ts:19`).
    pub fn required<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut deps = BTreeMap::new();
        for name in names {
            deps.insert(name.into(), None);
        }
        Self { deps }
    }

    /// Add one required service without intercept config.
    pub fn require(mut self, name: impl Into<String>) -> Self {
        self.deps.insert(name.into(), None);
        self
    }

    /// Map-form dependency entry: required service with optional intercept metadata
    /// (`upstream/dsh/vendor/cordis/src/registry.ts:19`).
    pub fn with_intercept(mut self, name: impl Into<String>, config: impl Into<String>) -> Self {
        self.deps.insert(name.into(), Some(config.into()));
        self
    }

    /// Normalize all declared dependency service names (`'.'` -> `':'`) into a canonical map.
    ///
    /// Mirrors `Inject.resolve()` (`upstream/dsh/vendor/cordis/src/registry.ts:68-88`).
    pub fn resolve(&self) -> Result<BTreeMap<String, Option<String>>, HarnessError> {
        let mut resolved = BTreeMap::new();
        for (raw_name, cfg) in &self.deps {
            let normalized = normalize_service_name(raw_name)?;
            resolved.insert(normalized, cfg.clone());
        }
        Ok(resolved)
    }

    /// Iterate raw declared service names.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.deps.keys().map(String::as_str)
    }

    /// Returns `true` when no service dependencies are declared.
    pub fn is_empty(&self) -> bool {
        self.deps.is_empty()
    }
}

/// Cordis plugin contract (`upstream/dsh/vendor/cordis/src/registry.ts:92-135`).
///
/// Plugins declare their required services via [`Plugin::inject`] and any required host
/// capabilities via [`Plugin::declared_caps`] (defaulting to `[]` = deny-all per Invariant #2).
pub trait Plugin: Send + Sync + 'static {
    /// Plugin display name (mirrors `Plugin.Base.name` in `registry.ts:100`).
    fn name(&self) -> &str;

    /// Required service dependencies (mirrors `Plugin.Base.inject` in `registry.ts:104`).
    fn inject(&self) -> Inject {
        Inject::empty()
    }

    /// Service names provided by this plugin (mirrors `Plugin.Base.provide` in `registry.ts:106`).
    fn provide(&self) -> Vec<String> {
        Vec::new()
    }

    /// Host capabilities declared by this plugin (`[]` by default per Blood `caps = []` / Invariant #2).
    fn declared_caps(&self) -> Vec<Cap> {
        Vec::new()
    }

    /// Plugin startup entrypoint (mirrors `Plugin.Object.apply(ctx, config)` in `registry.ts:132`).
    fn apply(&self, ctx: &Context) -> Result<(), HarnessError>;
}

type PluginFn = Box<dyn Fn(&Context) -> Result<(), HarnessError> + Send + Sync>;

/// Closure-backed [`Plugin`] builder mirroring `Plugin.Function`
/// (`upstream/dsh/vendor/cordis/src/registry.ts:122`).
pub struct FnPlugin {
    name: String,
    inject: Inject,
    provide: Vec<String>,
    declared_caps: Vec<Cap>,
    callback: PluginFn,
}

impl FnPlugin {
    /// Create a function plugin with empty `inject`, empty `provide`, and `declared_caps = []`.
    pub fn new(
        name: impl Into<String>,
        callback: impl Fn(&Context) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            name: name.into(),
            inject: Inject::empty(),
            provide: Vec::new(),
            declared_caps: Vec::new(),
            callback: Box::new(callback),
        }
    }

    /// Attach required [`Inject`] service dependencies.
    pub fn with_inject(mut self, inject: Inject) -> Self {
        self.inject = inject;
        self
    }

    /// Declare service names provided by this plugin.
    pub fn with_provide<I, S>(mut self, names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.provide = names.into_iter().map(Into::into).collect();
        self
    }

    /// Declare host capabilities required by this plugin (must be covered by approved `Grant`s at
    /// mount time).
    pub fn with_declared_caps(mut self, caps: impl IntoIterator<Item = Cap>) -> Self {
        self.declared_caps = caps.into_iter().collect();
        self
    }
}

impl Plugin for FnPlugin {
    fn name(&self) -> &str {
        &self.name
    }

    fn inject(&self) -> Inject {
        self.inject.clone()
    }

    fn provide(&self) -> Vec<String> {
        self.provide.clone()
    }

    fn declared_caps(&self) -> Vec<Cap> {
        self.declared_caps.clone()
    }

    fn apply(&self, ctx: &Context) -> Result<(), HarnessError> {
        (self.callback)(ctx)
    }
}

/// Inspectable summary of a registered plugin runtime (`registry.ts:138-146`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginRuntimeInfo {
    /// Registered plugin name.
    pub name: String,
    /// Normalized service names declared by this plugin.
    pub provide: Vec<String>,
    /// Live fiber IDs currently running for this plugin.
    pub fiber_ids: Vec<FiberId>,
}

/// Plugin registry service bound to a [`Context`].
///
/// Mirrors `class RegistryService` (`upstream/dsh/vendor/cordis/src/registry.ts:195-336`).
#[derive(Clone)]
pub struct RegistryService {
    ctx: Context,
}

impl RegistryService {
    pub(crate) fn new(ctx: Context) -> Self {
        Self { ctx }
    }

    /// Number of registered plugin runtimes currently active (`registry.ts:212`).
    pub fn size(&self) -> usize {
        self.ctx.runtime().registry_size()
    }

    /// Check whether a plugin with `name` currently has at least one live fiber (`registry.ts:238`).
    pub fn has(&self, name: &str) -> bool {
        self.ctx.runtime().registry_has(name)
    }

    /// Look up the runtime info for a registered plugin (`registry.ts:227`).
    pub fn get(&self, name: &str) -> Option<PluginRuntimeInfo> {
        self.ctx.runtime().registry_get(name)
    }

    /// Dispose every running fiber of plugin `name` and remove its runtime record (`registry.ts:249`).
    pub fn delete(&self, name: &str) -> Result<bool, HarnessError> {
        self.ctx.runtime().registry_delete(name)
    }

    /// Mount `plugin` in the current context with default **`caps = []` (deny-all)**
    /// (`registry.ts:297` + Invariant #2).
    ///
    /// Fails closed without executing `plugin.apply()` if:
    /// - any declared `Inject` dependency is missing or unavailable (`ErrorCode::NotFound`);
    /// - the plugin declares any `Cap` without an approved `Grant` (`ErrorCode::CapabilityDenied`);
    /// - the parent fiber is unloading or disposed (`ErrorCode::InvalidState`).
    pub fn plugin<P: Plugin>(&self, plugin: P) -> Result<FiberHandle, HarnessError> {
        self.plugin_with_grants(plugin, std::iter::empty())
    }

    /// Mount `plugin` in the current context with explicitly approved [`Grant`] entries.
    ///
    /// Enforces monotonic capability attenuation (Invariant #2): every capability in `grants`
    /// must already be authorized by `self.ctx.gate()` (including on root, where `root_gate`
    /// defines the delegatable upper bound). Even when mounted from a parent context that holds
    /// grants, the child plugin only receives capabilities explicitly listed in `grants` (no
    /// ambient grant inheritance).
    pub fn plugin_with_grants<P: Plugin>(
        &self,
        plugin: P,
        grants: impl IntoIterator<Item = Grant>,
    ) -> Result<FiberHandle, HarnessError> {
        self.ctx
            .runtime()
            .mount_plugin(&self.ctx, Arc::new(plugin), grants.into_iter().collect())
    }

    /// Shorthand for mounting an anonymous/named callback plugin declaring `deps`
    /// (`upstream/dsh/vendor/cordis/src/registry.ts:281`).
    pub fn inject(
        &self,
        deps: Inject,
        name: impl Into<String>,
        callback: impl Fn(&Context) -> Result<(), HarnessError> + Send + Sync + 'static,
    ) -> Result<FiberHandle, HarnessError> {
        self.plugin(FnPlugin::new(name, callback).with_inject(deps))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fiber::FiberState;
    use harness_caps::{CapabilityGate, ClockCap, FsCap, HostCaps, ProcessCap, ProcessSpec, SimHost};
    use harness_types::{ErrorCode, SafePath};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[test]
    fn missing_inject_dependency_rejects_plugin_without_calling_apply() {
        let root = Context::root();
        let called = Arc::new(AtomicBool::new(false));
        let called_flag = Arc::clone(&called);

        let plugin = FnPlugin::new("needs-db", move |_ctx| {
            called_flag.store(true, Ordering::SeqCst);
            Ok(())
        })
        .with_inject(Inject::required(["db", "std.cache"]));

        let err = root.plugin(plugin).unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.found.contains("db"));
        assert!(err.found.contains("std:cache"));
        assert!(!called.load(Ordering::SeqCst), "apply() must not run when deps are missing");
        assert_eq!(root.registry().size(), 0);
        assert!(!root.registry().has("needs-db"));
    }

    #[test]
    fn plugin_mount_defaults_to_deny_all_caps_even_when_root_has_grants() {
        let sim = Arc::new(SimHost::new(5_000));
        let root_gate = CapabilityGate::from_grants(
            "root",
            [Grant::direct([Cap::Fs, Cap::Clock, Cap::Process])],
        );
        let root = Context::root_with_host(Arc::clone(&sim) as Arc<dyn HostCaps>, root_gate);

        // 1. Plugin with no Grants cannot obtain HostCaps / FsCap / ClockCap / ProcessCap.
        let unprivileged = root
            .plugin(FnPlugin::new("unprivileged", |ctx| {
                assert!(ctx.gate().granted_caps().is_empty());
                assert_eq!(
                    ctx.host_caps().unwrap_err().code,
                    ErrorCode::CapabilityDenied
                );
                assert_eq!(
                    ctx.fs_cap().unwrap_err().code,
                    ErrorCode::CapabilityDenied
                );
                assert_eq!(
                    ctx.clock_cap().unwrap_err().code,
                    ErrorCode::CapabilityDenied
                );
                assert_eq!(
                    ctx.process_cap().unwrap_err().code,
                    ErrorCode::CapabilityDenied
                );
                assert_eq!(
                    ctx.request_host_caps(&[]).unwrap_err().code,
                    ErrorCode::CapabilityDenied
                );
                Ok(())
            }))
            .unwrap();
        assert_eq!(unprivileged.state(), FiberState::Active);
        unprivileged.dispose().unwrap();

        // 2. Plugin declaring Cap::Fs without an approved Grant is rejected before apply() runs.
        let ran = Arc::new(AtomicBool::new(false));
        let ran_flag = Arc::clone(&ran);
        let err = root
            .plugin(
                FnPlugin::new("undeclared-grant", move |_| {
                    ran_flag.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .with_declared_caps([Cap::Fs]),
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        assert!(!ran.load(Ordering::SeqCst));

        // 3. Plugin with explicit Grant([Cap::Fs]) gets FsCap only; Clock & Process remain denied.
        let granted = root
            .plugin_with_grants(
                FnPlugin::new("fs-writer", |ctx| {
                    let fs = ctx.fs_cap()?;
                    let path = SafePath::new("plugin/out.txt")?;
                    fs.write_string(&path, "hello-from-plugin")?;
                    assert_eq!(fs.read_to_string(&path)?, "hello-from-plugin");

                    // Least privilege: Clock & Process remain denied!
                    assert_eq!(
                        ctx.clock_cap().unwrap_err().code,
                        ErrorCode::CapabilityDenied
                    );
                    assert_eq!(
                        ctx.process_cap().unwrap_err().code,
                        ErrorCode::CapabilityDenied
                    );
                    assert_eq!(
                        fs.now_ms().unwrap_err().code,
                        ErrorCode::CapabilityDenied
                    );
                    assert_eq!(
                        fs.run(&ProcessSpec::new("sh")).unwrap_err().code,
                        ErrorCode::CapabilityDenied
                    );
                    Ok(())
                })
                .with_declared_caps([Cap::Fs]),
                [Grant::direct([Cap::Fs])],
            )
            .unwrap();
        assert_eq!(granted.state(), FiberState::Active);
        granted.dispose().unwrap();
    }

    #[test]
    fn failed_plugin_apply_rolls_back_partial_services_and_effects() {
        let root = Context::root();
        let rolled_back = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let rb = Arc::clone(&rolled_back);

        let err = root
            .plugin(FnPlugin::new("partial-fail", move |ctx| {
                ctx.provide("ephemeral", 42u32)?;
                let rb1 = Arc::clone(&rb);
                ctx.effect_fn("cleanup-1", move || {
                    rb1.lock().unwrap().push("cleanup-1");
                    Ok(())
                })?;
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "startup ok",
                    "startup failed midway",
                    "test::partial_fail",
                    "fix plugin startup",
                ))
            }))
            .unwrap_err();

        assert_eq!(err.code, ErrorCode::EffectFailed);
        assert!(!root.has("ephemeral").unwrap());
        assert_eq!(*rolled_back.lock().unwrap(), vec!["cleanup-1"]);
        assert_eq!(root.registry().size(), 0);
    }

    #[test]
    fn deny_all_plugin_cannot_escalate_caps_via_child_plugin_with_grants() {
        let sim = Arc::new(SimHost::new(5_000));
        let root_gate = CapabilityGate::from_grants(
            "root",
            [Grant::direct([Cap::Fs, Cap::Clock, Cap::Process])],
        );
        let root = Context::root_with_host(Arc::clone(&sim) as Arc<dyn HostCaps>, root_gate);

        let child_ran = Arc::new(AtomicBool::new(false));
        let child_ran_outer = Arc::clone(&child_ran);

        // Outer plugin has default caps=[] (no grants); attempting to mint Cap::Fs for a child
        // inside apply() must fail closed with CapabilityDenied without calling child apply().
        let outer = root
            .plugin(FnPlugin::new("deny-all-parent", move |ctx| {
                let flag1 = Arc::clone(&child_ran_outer);
                let err_declared = ctx
                    .plugin_with_grants(
                        FnPlugin::new("escalated-declared", move |_| {
                            flag1.store(true, Ordering::SeqCst);
                            Ok(())
                        })
                        .with_declared_caps([Cap::Fs]),
                        [Grant::direct([Cap::Fs])],
                    )
                    .unwrap_err();
                assert_eq!(err_declared.code, ErrorCode::CapabilityDenied);
                assert!(err_declared.found.contains("Fs"));

                let flag2 = Arc::clone(&child_ran_outer);
                let err_undeclared = ctx
                    .plugin_with_grants(
                        FnPlugin::new("escalated-undeclared", move |_| {
                            flag2.store(true, Ordering::SeqCst);
                            Ok(())
                        }),
                        [Grant::direct([Cap::Fs])],
                    )
                    .unwrap_err();
                assert_eq!(err_undeclared.code, ErrorCode::CapabilityDenied);
                Ok(())
            }))
            .unwrap();

        assert!(!child_ran.load(Ordering::SeqCst));
        assert!(!root.registry().has("escalated-declared"));
        assert!(!root.registry().has("escalated-undeclared"));
        outer.dispose().unwrap();

        // Root with deny-all gate also enforces the upper bound: cannot grant Cap::Fs.
        let deny_root = Context::root_with_deny_all_host(sim as Arc<dyn HostCaps>);
        let root_child_ran = Arc::new(AtomicBool::new(false));
        let rcr = Arc::clone(&root_child_ran);
        let err = deny_root
            .plugin_with_grants(
                FnPlugin::new("root-escalated", move |_| {
                    rcr.store(true, Ordering::SeqCst);
                    Ok(())
                })
                .with_declared_caps([Cap::Fs]),
                [Grant::direct([Cap::Fs])],
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::CapabilityDenied);
        assert!(!root_child_ran.load(Ordering::SeqCst));
        assert_eq!(deny_root.registry().size(), 0);
    }

    #[test]
    fn plugin_with_fs_cap_cannot_grant_process_cap_to_child_plugin() {
        let sim = Arc::new(SimHost::new(5_000));
        let root_gate = CapabilityGate::from_grants(
            "root",
            [Grant::direct([Cap::Fs, Cap::Clock, Cap::Process])],
        );
        let root = Context::root_with_host(Arc::clone(&sim) as Arc<dyn HostCaps>, root_gate);

        let process_child_ran = Arc::new(AtomicBool::new(false));
        let pcr = Arc::clone(&process_child_ran);
        let fs_child_ran = Arc::new(AtomicBool::new(false));
        let fcr = Arc::clone(&fs_child_ran);

        let parent = root
            .plugin_with_grants(
                FnPlugin::new("fs-only-parent", move |ctx| {
                    // Attempting to grant Cap::Process when parent only holds Cap::Fs is rejected.
                    let flag = Arc::clone(&pcr);
                    let err = ctx
                        .plugin_with_grants(
                            FnPlugin::new("process-child", move |_| {
                                flag.store(true, Ordering::SeqCst);
                                Ok(())
                            })
                            .with_declared_caps([Cap::Process]),
                            [Grant::direct([Cap::Process])],
                        )
                        .unwrap_err();
                    assert_eq!(err.code, ErrorCode::CapabilityDenied);
                    assert!(err.found.contains("Process"));

                    // Delegating a subset of parent's own caps (Cap::Fs) succeeds.
                    let fs_flag = Arc::clone(&fcr);
                    let _child_ok = ctx.plugin_with_grants(
                        FnPlugin::new("fs-child", move |cctx| {
                            fs_flag.store(true, Ordering::SeqCst);
                            let fs = cctx.fs_cap()?;
                            fs.write_string(&SafePath::new("child/ok.txt")?, "delegated")?;
                            assert_eq!(
                                cctx.process_cap().unwrap_err().code,
                                ErrorCode::CapabilityDenied
                            );
                            Ok(())
                        })
                        .with_declared_caps([Cap::Fs]),
                        [Grant::direct([Cap::Fs])],
                    )?;
                    Ok(())
                })
                .with_declared_caps([Cap::Fs]),
                [Grant::direct([Cap::Fs])],
            )
            .unwrap();

        assert!(!process_child_ran.load(Ordering::SeqCst));
        assert!(!root.registry().has("process-child"));
        assert!(fs_child_ran.load(Ordering::SeqCst));
        assert!(root.registry().has("fs-child"));
        parent.dispose().unwrap();
        assert_eq!(root.registry().size(), 0);
    }
}
