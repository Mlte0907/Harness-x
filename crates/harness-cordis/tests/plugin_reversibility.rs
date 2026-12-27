//! Integration tests for M0-006: Plugin mount/unload reversibility, Fiber lifecycle state machine
//! enforcement, LIFO effect cleanup with idempotency and error aggregation, typed event bus
//! teardown, and deny-by-default `HostCaps` gating.
//!
//! # Provenance
//! - **Plan**: `docs/harnessx-plan-v3.md` §6 (M0 phase gate: 插件挂载/卸载可逆且有测试)
//! - **Task cards**: `docs/tasks/M0-batch2.yaml` (`M0-005`, `M0-006`)
//! - **DSH baseline**: `upstream/dsh/vendor/cordis/src/{context,reflect,registry,fiber,events}.ts`

use std::sync::{Arc, Mutex};

use harness_caps::{Cap, CapabilityGate, FsCap, Grant, HostCaps, SimHost};
use harness_cordis::{
    Context, Event, FiberState, FnPlugin, Inject, PluginEvent, ServiceEvent, StatusChange,
    StatusEvent,
};
use harness_types::{ErrorCode, HarnessError, SafePath};

struct AuditEvent;
impl Event for AuditEvent {
    const NAME: &'static str = "integration/audit";
    type Payload = String;
    type Output = ();
}

struct PipelineEvent;
impl Event for PipelineEvent {
    const NAME: &'static str = "integration/pipeline";
    type Payload = String;
    type Output = String;
}

#[test]
fn plugin_mount_and_unload_is_fully_reversible() {
    let sim = Arc::new(SimHost::new(10_000));
    let root_gate = CapabilityGate::from_grants("root", [Grant::direct([Cap::Fs, Cap::Clock])]);
    let root = Context::root_with_host(Arc::clone(&sim) as Arc<dyn HostCaps>, root_gate);

    // Pre-mount baseline: provide a parent service `"config"` and observe lifecycle events.
    let _base_cfg = root.provide("config", "v1-root".to_owned()).unwrap();
    let status_log = Arc::new(Mutex::new(Vec::<(String, FiberState, FiberState)>::new()));
    let status_log_cb = Arc::clone(&status_log);
    let _status_sub = root
        .on_emit::<StatusEvent>(move |ev: &StatusChange| {
            status_log_cb
                .lock()
                .unwrap()
                .push((ev.name.clone(), ev.old_state, ev.new_state));
            Ok(())
        })
        .unwrap();

    let plugin_events = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let plugin_events_cb = Arc::clone(&plugin_events);
    let _plugin_sub = root
        .on_emit::<PluginEvent>(move |ev| {
            plugin_events_cb
                .lock()
                .unwrap()
                .push((ev.name.clone(), ev.disposed));
            Ok(())
        })
        .unwrap();

    let service_events = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
    let service_events_cb = Arc::clone(&service_events);
    let _service_sub = root
        .on_emit::<ServiceEvent>(move |ev| {
            service_events_cb
                .lock()
                .unwrap()
                .push((ev.name.clone(), ev.provided));
            Ok(())
        })
        .unwrap();

    // Create a child context where the plugin will shadow `"config"` AND provide `"cache"`.
    let child = root.child();
    assert_eq!(*child.locate::<String>("config").unwrap(), "v1-root");
    assert!(!child.has("cache").unwrap());
    assert_eq!(child.events().listener_count(AuditEvent::NAME), 0);
    assert_eq!(child.events().listener_count(PipelineEvent::NAME), 0);
    assert_eq!(child.registry().size(), 0);

    let cleanup_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let audit_hits = Arc::new(Mutex::new(Vec::<String>::new()));

    let co = Arc::clone(&cleanup_order);
    let ah = Arc::clone(&audit_hits);

    let plugin = FnPlugin::new("cache-plugin", move |ctx| {
        // Verify injected intercept & parent service visibility.
        assert_eq!(*ctx.locate::<String>("config")?, "v1-root");
        assert_eq!(ctx.resolve_intercepts("config")?, vec!["mode=strict"]);

        // Use granted FsCap via SimHost.
        let fs = ctx.fs_cap()?;
        fs.write_string(&SafePath::new("cache/state.txt")?, "mounted")?;

        // 1. Register effect #1 (multi-disposable EffectScope).
        let co1 = Arc::clone(&co);
        let co2 = Arc::clone(&co);
        ctx.effect("setup-handles", move |scope| {
            scope.defer("handle-a", move || {
                co1.lock().unwrap().push("handle-a");
                Ok(())
            });
            scope.defer("handle-b", move || {
                co2.lock().unwrap().push("handle-b");
                Ok(())
            });
            Ok(())
        })?;

        // 2. Shadow parent `"config"` in child scope and provide new `"cache"` service.
        ctx.provide("config", "v2-plugin-shadow".to_owned())?;
        ctx.provide("cache", 999u64)?;

        // 3. Register typed event listeners (emit + waterfall).
        let ah_cb = Arc::clone(&ah);
        ctx.on_emit::<AuditEvent>(move |msg| {
            ah_cb.lock().unwrap().push(msg.clone());
            Ok(())
        })?;
        ctx.on_waterfall::<PipelineEvent>(|tag, next| {
            let inner = next()?;
            Ok(format!("cache-plugin[{tag}]({inner})"))
        })?;

        // 4. Mount a nested child plugin that depends on `"cache"`.
        let co_nested = Arc::clone(&co);
        let _nested = ctx.plugin(
            FnPlugin::new("nested-consumer", move |nctx| {
                assert_eq!(*nctx.locate::<u64>("cache")?, 999);
                let cn = Arc::clone(&co_nested);
                nctx.effect_fn("nested-cleanup", move || {
                    cn.lock().unwrap().push("nested-cleanup");
                    Ok(())
                })?;
                Ok(())
            })
            .with_inject(Inject::required(["cache"])),
        )?;

        // 5. Register final outer effect #2.
        let co3 = Arc::clone(&co);
        ctx.effect_fn("outer-final", move || {
            co3.lock().unwrap().push("outer-final");
            Ok(())
        })?;

        Ok(())
    })
    .with_inject(Inject::empty().with_intercept("config", "mode=strict"))
    .with_provide(["cache"])
    .with_declared_caps([Cap::Fs]);

    // Mount plugin with explicit Cap::Fs grant.
    let fiber = child
        .plugin_with_grants(plugin, [Grant::direct([Cap::Fs])])
        .unwrap();

    // Verify active state post-mount.
    assert_eq!(fiber.state(), FiberState::Active);
    assert!(fiber.uid().is_some());
    assert_eq!(fiber.name(), "cache-plugin");
    assert_eq!(child.registry().size(), 2); // cache-plugin + nested-consumer
    assert!(child.registry().has("cache-plugin"));
    assert!(child.registry().has("nested-consumer"));

    // Services visible in child scope; root `"config"` untouched.
    assert_eq!(*child.locate::<String>("config").unwrap(), "v2-plugin-shadow");
    assert_eq!(*root.locate::<String>("config").unwrap(), "v1-root");
    assert_eq!(*child.locate::<u64>("cache").unwrap(), 999);

    // Events active.
    child.emit::<AuditEvent>(&"ping-1".into()).unwrap();
    assert_eq!(*audit_hits.lock().unwrap(), vec!["ping-1"]);
    let piped = child
        .waterfall::<PipelineEvent>(&"req".into(), || Ok("core".into()))
        .unwrap();
    assert_eq!(piped, "cache-plugin[req](core)");
    assert!(!fiber.get_effects().is_empty());

    // Illegal transitions on active fiber return structured InvalidState.
    assert_eq!(
        fiber.transition(FiberState::Active).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        fiber.transition(FiberState::Disposed).unwrap_err().code,
        ErrorCode::InvalidState
    );

    // Unload plugin!
    fiber.dispose().unwrap();

    // Verify complete reversibility:
    // 1. Fiber is disposed (terminal), uid cleared, effects empty.
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(fiber.uid(), None);
    assert!(fiber.get_effects().is_empty());
    assert_eq!(
        fiber.assert_active().unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        fiber.ctx().effect_fn("too-late", || Ok(())).unwrap_err().code,
        ErrorCode::InvalidState
    );
    assert_eq!(
        fiber.transition(FiberState::Active).unwrap_err().code,
        ErrorCode::InvalidState
    );

    // 2. Effects cleaned up in strict reverse registration order (LIFO):
    //    outer-final -> nested-cleanup -> handle-b -> handle-a!
    assert_eq!(
        *cleanup_order.lock().unwrap(),
        vec!["outer-final", "nested-cleanup", "handle-b", "handle-a"]
    );

    // 3. Provided service `"cache"` disappeared; shadowed `"config"` fell back to root `"v1-root"`.
    assert!(!child.has("cache").unwrap());
    assert_eq!(
        child.locate::<u64>("cache").unwrap_err().code,
        ErrorCode::NotFound
    );
    assert_eq!(*child.locate::<String>("config").unwrap(), "v1-root");

    // 4. Event listeners completely gone; emitting does nothing, waterfall goes straight to inner.
    assert_eq!(child.events().listener_count(AuditEvent::NAME), 0);
    assert_eq!(child.events().listener_count(PipelineEvent::NAME), 0);
    child.emit::<AuditEvent>(&"ping-2".into()).unwrap();
    assert_eq!(*audit_hits.lock().unwrap(), vec!["ping-1"]);
    let piped_after = child
        .waterfall::<PipelineEvent>(&"req".into(), || Ok("core".into()))
        .unwrap();
    assert_eq!(piped_after, "core");

    // 5. Plugin registry back to empty (both parent and nested child removed).
    assert_eq!(child.registry().size(), 0);
    assert!(!child.registry().has("cache-plugin"));
    assert!(!child.registry().has("nested-consumer"));

    // 6. Dispose is strictly idempotent: calling again succeeds and re-runs nothing.
    fiber.dispose().unwrap();
    assert_eq!(
        *cleanup_order.lock().unwrap(),
        vec!["outer-final", "nested-cleanup", "handle-b", "handle-a"]
    );

    // 7. Lifecycle events recorded Pending -> Loading -> Active -> Unloading -> Disposed for cache-plugin.
    let cache_transitions: Vec<(FiberState, FiberState)> = status_log
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, _, _)| name == "cache-plugin")
        .map(|(_, from, to)| (*from, *to))
        .collect();
    assert_eq!(
        cache_transitions,
        vec![
            (FiberState::Pending, FiberState::Loading),
            (FiberState::Loading, FiberState::Active),
            (FiberState::Active, FiberState::Unloading),
            (FiberState::Unloading, FiberState::Disposed),
        ]
    );
    assert!(plugin_events
        .lock()
        .unwrap()
        .contains(&("cache-plugin".to_owned(), false)));
    assert!(plugin_events
        .lock()
        .unwrap()
        .contains(&("cache-plugin".to_owned(), true)));
    assert!(service_events
        .lock()
        .unwrap()
        .contains(&("cache".to_owned(), true)));
    assert!(service_events
        .lock()
        .unwrap()
        .contains(&("cache".to_owned(), false)));

    // 8. Re-mounting a fresh plugin providing `"cache"` succeeds (zero leaked state!).
    let remounted = child
        .plugin(FnPlugin::new("cache-plugin-v2", |ctx| {
            ctx.provide("cache", 1000u64)?;
            Ok(())
        }))
        .unwrap();
    assert_eq!(*child.locate::<u64>("cache").unwrap(), 1000);
    remounted.dispose().unwrap();
    assert!(!child.has("cache").unwrap());
}

#[test]
fn fiber_dispose_aggregates_disposable_failures_without_blocking_cleanup() {
    let root = Context::root();
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);
    let o3 = Arc::clone(&order);
    let o4 = Arc::clone(&order);

    let fiber = root
        .plugin(FnPlugin::new("faulty-teardown", move |ctx| {
            ctx.provide("ephemeral-svc", "live".to_owned())?;

            let c1 = Arc::clone(&o1);
            ctx.effect_fn("first-ok", move || {
                c1.lock().unwrap().push("first-ok");
                Ok(())
            })?;

            let c2 = Arc::clone(&o2);
            ctx.effect_fn("second-err", move || {
                c2.lock().unwrap().push("second-err");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "clean second",
                    "second-failure",
                    "test::second",
                    "handle second",
                ))
            })?;

            let c3 = Arc::clone(&o3);
            ctx.effect_fn("third-ok", move || {
                c3.lock().unwrap().push("third-ok");
                Ok(())
            })?;

            let c4 = Arc::clone(&o4);
            ctx.effect_fn("fourth-err", move || {
                c4.lock().unwrap().push("fourth-err");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "clean fourth",
                    "fourth-failure",
                    "test::fourth",
                    "handle fourth",
                ))
            })?;

            Ok(())
        }))
        .unwrap();

    assert!(root.has("ephemeral-svc").unwrap());

    let err = fiber.dispose().unwrap_err();
    assert_eq!(err.code, ErrorCode::EffectFailed);
    assert!(err.found.contains("2 disposable(s) failed"));
    assert!(err.found.contains("fourth-failure"));
    assert!(err.found.contains("second-failure"));

    // Every disposable ran in reverse order despite errors, AND the provided service was removed!
    assert_eq!(
        *order.lock().unwrap(),
        vec!["fourth-err", "third-ok", "second-err", "first-ok"]
    );
    assert!(!root.has("ephemeral-svc").unwrap());
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(root.registry().size(), 0);

    // Idempotent second dispose returns Ok(()) and runs nothing.
    fiber.dispose().unwrap();
    assert_eq!(
        *order.lock().unwrap(),
        vec!["fourth-err", "third-ok", "second-err", "first-ok"]
    );
}

#[test]
fn fiber_restart_reloads_plugin_and_rejects_when_dependency_disappears() {
    let root = Context::root();
    let db_disp = root.provide("db", "db-ready".to_owned()).unwrap();
    let runs = Arc::new(Mutex::new(0u32));
    let runs_cb = Arc::clone(&runs);

    let fiber = root
        .plugin(
            FnPlugin::new("worker", move |ctx| {
                let mut count = runs_cb.lock().unwrap();
                *count += 1;
                let n = *count;
                ctx.provide("worker-gen", n)?;
                Ok(())
            })
            .with_inject(Inject::required(["db"])),
        )
        .unwrap();

    assert_eq!(*root.locate::<u32>("worker-gen").unwrap(), 1);
    fiber.restart().unwrap();
    assert_eq!(*root.locate::<u32>("worker-gen").unwrap(), 2);
    assert_eq!(fiber.state(), FiberState::Active);

    // Removing `"db"` causes restart to fail with NotFound and park fiber in Pending.
    db_disp.dispose().unwrap();
    let err = fiber.restart().unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
    assert_eq!(fiber.state(), FiberState::Pending);
    assert!(!root.has("worker-gen").unwrap());

    fiber.dispose().unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
}

#[test]
fn fiber_restart_unload_failure_exits_unloading_and_remains_disposable() {
    let root = Context::root();
    let cleanup_log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let log_for_plugin = Arc::clone(&cleanup_log);

    let fiber = root
        .plugin(FnPlugin::new("unload-fails-on-restart", move |ctx| {
            ctx.provide("transient-svc", "v1".to_owned())?;
            let l1 = Arc::clone(&log_for_plugin);
            ctx.effect_fn("ok-first", move || {
                l1.lock().unwrap().push("ok-first");
                Ok(())
            })?;
            let l2 = Arc::clone(&log_for_plugin);
            ctx.effect_fn("boom-second", move || {
                l2.lock().unwrap().push("boom-second");
                Err(HarnessError::new(
                    ErrorCode::EffectFailed,
                    "clean unload",
                    "unload disposable failed",
                    "test::restart_unload_fail",
                    "fix unload disposable",
                ))
            })?;
            Ok(())
        }))
        .unwrap();

    assert_eq!(fiber.state(), FiberState::Active);
    assert!(root.has("transient-svc").unwrap());

    // Restart fails during unload, but all disposables run and fiber MUST NOT stay stuck in Unloading.
    let err = fiber.restart().unwrap_err();
    assert_eq!(err.code, ErrorCode::EffectFailed);
    assert!(err.found.contains("unload disposable failed"));
    assert_eq!(
        *cleanup_log.lock().unwrap(),
        vec!["boom-second", "ok-first"]
    );
    assert!(!root.has("transient-svc").unwrap());
    assert!(fiber.get_effects().is_empty());
    assert_eq!(fiber.state(), FiberState::Pending);
    assert_ne!(fiber.state(), FiberState::Unloading);

    // Fiber can still be cleanly disposed and detached from registry.
    fiber.dispose().unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(fiber.uid(), None);
    assert_eq!(root.registry().size(), 0);
}

#[test]
fn fiber_restart_apply_failure_rolls_back_partial_services_and_effects_then_marks_failed() {
    let root = Context::root();
    let run_count = Arc::new(Mutex::new(0u32));
    let rollback_order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let rc = Arc::clone(&run_count);
    let rb = Arc::clone(&rollback_order);
    let fiber = root
        .plugin(FnPlugin::new("flaky-restart", move |ctx| {
            let mut count = rc.lock().unwrap();
            *count += 1;
            let n = *count;
            if n == 1 {
                ctx.provide("gen-svc", 1u32)?;
                return Ok(());
            }

            // Second run (restart) registers partial service, effects, and listener before failing.
            ctx.provide("partial-svc", 2u32)?;
            let rb1 = Arc::clone(&rb);
            ctx.effect_fn("partial-eff-1", move || {
                rb1.lock().unwrap().push("partial-eff-1");
                Ok(())
            })?;
            ctx.on_emit::<AuditEvent>(|_| Ok(()))?;
            let rb2 = Arc::clone(&rb);
            ctx.effect_fn("partial-eff-2", move || {
                rb2.lock().unwrap().push("partial-eff-2");
                Ok(())
            })?;

            Err(HarnessError::new(
                ErrorCode::EffectFailed,
                "restart apply ok",
                "restart apply exploded midway",
                "test::restart_apply_fail",
                "fix restart apply",
            ))
        }))
        .unwrap();

    assert_eq!(*root.locate::<u32>("gen-svc").unwrap(), 1);
    assert_eq!(fiber.state(), FiberState::Active);

    let err = fiber.restart().unwrap_err();
    assert_eq!(err.code, ErrorCode::EffectFailed);
    assert!(err.found.contains("restart apply exploded midway"));

    // All partial disposables were drained in reverse order, services/listeners gone, state Failed.
    assert_eq!(fiber.state(), FiberState::Failed);
    assert_eq!(
        *rollback_order.lock().unwrap(),
        vec!["partial-eff-2", "partial-eff-1"]
    );
    assert!(!root.has("gen-svc").unwrap());
    assert!(!root.has("partial-svc").unwrap());
    assert_eq!(root.events().listener_count(AuditEvent::NAME), 0);
    assert!(fiber.get_effects().is_empty());

    // Disposing a Failed fiber works cleanly and removes it from registry.
    fiber.dispose().unwrap();
    assert_eq!(fiber.state(), FiberState::Disposed);
    assert_eq!(root.registry().size(), 0);
}
