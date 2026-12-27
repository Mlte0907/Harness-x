//! Canonical Cordis contract-diff scenario (`M1.5-005`) executed against `harness-cordis`.
//!
//! Produces deterministic canonical JSONL lines directly mirroring
//! `tools/contract-diff/dsh-cordis-scenario.ts` (which executes upstream
//! `upstream/dsh/vendor/cordis/src/*.ts` under Node v24 `--experimental-transform-types`).
//!
//! # Provenance
//! - **DSH baseline** (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//!   - `upstream/dsh/vendor/cordis/src/context.ts` (`Context`, `isolate`)
//!   - `upstream/dsh/vendor/cordis/src/reflect.ts` (`provide`, `get`, `locate`, dot->colon normalization)
//!   - `upstream/dsh/vendor/cordis/src/registry.ts` (`plugin`, `inject`)
//!   - `upstream/dsh/vendor/cordis/src/fiber.ts` (`FiberState`, `effect`, LIFO `dispose`)
//!   - `upstream/dsh/vendor/cordis/src/events.ts` (`emit`, `serial`, `bail`, `waterfall`, `prepend`, `once`)
//! - **Blood discipline** (`blood 0.0.23`):
//!   - `upstream/blood-guide/effects.txt:5-23` (100% pure function, zero direct stdout/fs/net I/O;
//!     returns `Vec<String>` so `main.rs` performs printing and `cargo test` verifies snapshots
//!     deterministically without spawning Node)
//!   - `upstream/blood-guide/ownership.txt:39-48` (explicit `FiberHandle::dispose()` and
//!     `Disposable::dispose()` consumption, Invariant #4)
//! - **Known documented differences** (also recorded in `docs/tasks/M1.5-batch3.yaml` M1.5-005):
//!   1. `parallel` dispatch mode is omitted because pure-std sync `harness-cordis` intentionally
//!      does not fake `DispatchMode::Parallel`.
//!   2. DSH `plugin()`/`dispose()`/`serial()` are async Promises; HarnessX is synchronous.
//!   3. Missing `inject` dependency mechanism: DSH leaves the fiber in `FiberState.PENDING`
//!      (`applied=false, active=false`), whereas HarnessX synchronously rejects `ctx.plugin()` with
//!      `Err(ErrorCode::NotFound)` (`applied=false, active=false`). Both sides emit the shared
//!      contract (`applied`, `active`) plus direct missing-service access rejection.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use harness_cordis::{Context, Event, EventOptions, FnPlugin, Inject};
use harness_types::HarnessError;

struct DemoEmitEvent;
impl Event for DemoEmitEvent {
    const NAME: &'static str = "demo/emit";
    type Payload = String;
    type Output = ();
}

struct DemoBailEvent;
impl Event for DemoBailEvent {
    const NAME: &'static str = "demo/bail";
    type Payload = String;
    type Output = String;
}

struct DemoSerialEvent;
impl Event for DemoSerialEvent {
    const NAME: &'static str = "demo/serial";
    type Payload = String;
    type Output = String;
}

struct DemoWaterfallEvent;
impl Event for DemoWaterfallEvent {
    const NAME: &'static str = "demo/waterfall";
    type Payload = String;
    type Output = String;
}

struct DemoWaterfallVetoEvent;
impl Event for DemoWaterfallVetoEvent {
    const NAME: &'static str = "demo/waterfall-veto";
    type Payload = String;
    type Output = String;
}

struct DemoAfterDisposeEvent;
impl Event for DemoAfterDisposeEvent {
    const NAME: &'static str = "demo/after-dispose";
    type Payload = String;
    type Output = ();
}

fn push_line(log: &Arc<Mutex<Vec<String>>>, line: String) {
    log.lock().expect("contract_diff log poisoned").push(line);
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt_str(val: Option<&str>) -> String {
    match val {
        Some(s) => json_str(s),
        None => "null".to_owned(),
    }
}

/// Execute the canonical Cordis contract-diff scenario against `harness-cordis` and return the
/// deterministic JSONL event lines (zero ambient I/O).
pub fn run_cordis_contract_scenario() -> Result<Vec<String>, HarnessError> {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let ctx = Context::root();

    // -------------------------------------------------------------------------
    // 1. Plugin mount order & service provide/inject visibility
    // -------------------------------------------------------------------------
    let log_a = Arc::clone(&lines);
    let fiber_a = ctx.plugin(
        FnPlugin::new("plugin-a", move |c| {
            push_line(&log_a, r#"{"step":"mount","plugin":"plugin-a"}"#.to_owned());
            let _ = c.provide("alpha", "v-alpha".to_owned())?;
            push_line(
                &log_a,
                r#"{"step":"provide","plugin":"plugin-a","service":"alpha","value":"v-alpha"}"#
                    .to_owned(),
            );
            Ok(())
        })
        .with_provide(["alpha"]),
    )?;

    let log_b = Arc::clone(&lines);
    let fiber_b = ctx.plugin(
        FnPlugin::new("plugin-b", move |c| {
            push_line(&log_b, r#"{"step":"mount","plugin":"plugin-b"}"#.to_owned());
            let alpha_val = c.locate::<String>("alpha")?;
            push_line(
                &log_b,
                format!(
                    r#"{{"step":"inject_read","plugin":"plugin-b","service":"alpha","value":{}}}"#,
                    json_str(&alpha_val)
                ),
            );
            let _ = c.provide("beta", "v-beta".to_owned())?;
            push_line(
                &log_b,
                r#"{"step":"provide","plugin":"plugin-b","service":"beta","value":"v-beta"}"#
                    .to_owned(),
            );
            Ok(())
        })
        .with_inject(Inject::required(["alpha"]))
        .with_provide(["beta"]),
    )?;

    let log_c = Arc::clone(&lines);
    let fiber_c = ctx.plugin(
        FnPlugin::new("plugin-c", move |c| {
            push_line(&log_c, r#"{"step":"mount","plugin":"plugin-c"}"#.to_owned());
            let alpha_val = c.locate::<String>("alpha")?;
            push_line(
                &log_c,
                format!(
                    r#"{{"step":"inject_read","plugin":"plugin-c","service":"alpha","value":{}}}"#,
                    json_str(&alpha_val)
                ),
            );
            let beta_val = c.locate::<String>("beta")?;
            push_line(
                &log_c,
                format!(
                    r#"{{"step":"inject_read","plugin":"plugin-c","service":"beta","value":{}}}"#,
                    json_str(&beta_val)
                ),
            );
            Ok(())
        })
        .with_inject(Inject::required(["alpha", "beta"])),
    )?;

    // -------------------------------------------------------------------------
    // 2. Service dot->colon normalization & isolation visibility
    // -------------------------------------------------------------------------
    let disp_cfg = ctx.provide("std.cfg", "root-cfg".to_owned())?;
    let cfg_val = ctx.get::<String>("std:cfg", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"root","service":"std:cfg","present":{},"value":{}}}"#,
            cfg_val.is_some(),
            json_opt_str(cfg_val.as_deref().map(String::as_str))
        ),
    );

    let iso_ctx = ctx.isolate("alpha")?;
    let iso_alpha = iso_ctx.get::<String>("alpha", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"isolated-alpha","service":"alpha","present":{},"value":{}}}"#,
            iso_alpha.is_some(),
            json_opt_str(iso_alpha.as_deref().map(String::as_str))
        ),
    );
    let iso_beta = iso_ctx.get::<String>("beta", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"isolated-alpha","service":"beta","present":{},"value":{}}}"#,
            iso_beta.is_some(),
            json_opt_str(iso_beta.as_deref().map(String::as_str))
        ),
    );

    let disp_iso_alpha = iso_ctx.provide("alpha", "iso-alpha".to_owned())?;
    let iso_alpha_shadow = iso_ctx.get::<String>("alpha", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"isolated-alpha-shadowed","service":"alpha","present":{},"value":{}}}"#,
            iso_alpha_shadow.is_some(),
            json_opt_str(iso_alpha_shadow.as_deref().map(String::as_str))
        ),
    );
    let root_alpha_after = ctx.get::<String>("alpha", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"root-after-iso-shadow","service":"alpha","present":{},"value":{}}}"#,
            root_alpha_after.is_some(),
            json_opt_str(root_alpha_after.as_deref().map(String::as_str))
        ),
    );

    disp_iso_alpha.dispose()?;
    let iso_alpha_gone = iso_ctx.get::<String>("alpha", true)?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_visibility","scope":"isolated-alpha-after-dispose","service":"alpha","present":{},"value":{}}}"#,
            iso_alpha_gone.is_some(),
            json_opt_str(iso_alpha_gone.as_deref().map(String::as_str))
        ),
    );
    disp_cfg.dispose()?;

    // -------------------------------------------------------------------------
    // 3. Event bus semantics: emit (prepend + once), bail, serial, waterfall (+veto)
    // -------------------------------------------------------------------------
    let log_e1 = Arc::clone(&lines);
    let disp_e1 = ctx.on_emit::<DemoEmitEvent>(move |payload| {
        push_line(
            &log_e1,
            format!(r#"{{"step":"emit","listener":"L1","payload":{}}}"#, json_str(payload)),
        );
        Ok(())
    })?;
    let log_e2 = Arc::clone(&lines);
    let disp_e2 = ctx.events().on_emit_with::<DemoEmitEvent>(
        EventOptions {
            prepend: true,
            global: false,
        },
        move |payload| {
            push_line(
                &log_e2,
                format!(r#"{{"step":"emit","listener":"L2","payload":{}}}"#, json_str(payload)),
            );
            Ok(())
        },
    )?;
    let log_e3 = Arc::clone(&lines);
    let _disp_e3 = ctx.events().once_emit::<DemoEmitEvent>(move |payload| {
        push_line(
            &log_e3,
            format!(
                r#"{{"step":"emit","listener":"L3-once","payload":{}}}"#,
                json_str(payload)
            ),
        );
        Ok(())
    })?;

    ctx.emit::<DemoEmitEvent>(&"p1".to_owned())?;
    ctx.emit::<DemoEmitEvent>(&"p2".to_owned())?;
    disp_e1.dispose()?;
    disp_e2.dispose()?;

    // bail
    let log_b1 = Arc::clone(&lines);
    let disp_b1 = ctx.events().on_bail::<DemoBailEvent>(move |arg| {
        push_line(
            &log_b1,
            format!(r#"{{"step":"bail_visit","listener":"B1","arg":{}}}"#, json_str(arg)),
        );
        Ok(None)
    })?;
    let log_b2 = Arc::clone(&lines);
    let disp_b2 = ctx.events().on_bail::<DemoBailEvent>(move |arg| {
        push_line(
            &log_b2,
            format!(r#"{{"step":"bail_visit","listener":"B2","arg":{}}}"#, json_str(arg)),
        );
        Ok(Some("hit-b2".to_owned()))
    })?;
    let log_b3 = Arc::clone(&lines);
    let disp_b3 = ctx.events().on_bail::<DemoBailEvent>(move |arg| {
        push_line(
            &log_b3,
            format!(r#"{{"step":"bail_visit","listener":"B3","arg":{}}}"#, json_str(arg)),
        );
        Ok(Some("hit-b3".to_owned()))
    })?;
    let bail_hit = ctx.bail::<DemoBailEvent>(&"q1".to_owned())?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"bail_result","arg":"q1","result":{}}}"#,
            json_opt_str(bail_hit.as_deref())
        ),
    );
    disp_b1.dispose()?;
    disp_b2.dispose()?;
    disp_b3.dispose()?;

    let bail_miss = ctx.bail::<DemoBailEvent>(&"q2".to_owned())?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"bail_result","arg":"q2","result":{}}}"#,
            json_opt_str(bail_miss.as_deref())
        ),
    );

    // serial
    let log_s1 = Arc::clone(&lines);
    let disp_s1 = ctx.events().on_serial::<DemoSerialEvent>(move |arg| {
        push_line(
            &log_s1,
            format!(r#"{{"step":"serial_visit","listener":"S1","arg":{}}}"#, json_str(arg)),
        );
        Ok(None)
    })?;
    let log_s2 = Arc::clone(&lines);
    let disp_s2 = ctx.events().on_serial::<DemoSerialEvent>(move |arg| {
        push_line(
            &log_s2,
            format!(r#"{{"step":"serial_visit","listener":"S2","arg":{}}}"#, json_str(arg)),
        );
        Ok(Some("hit-s2".to_owned()))
    })?;
    let log_s3 = Arc::clone(&lines);
    let disp_s3 = ctx.events().on_serial::<DemoSerialEvent>(move |arg| {
        push_line(
            &log_s3,
            format!(r#"{{"step":"serial_visit","listener":"S3","arg":{}}}"#, json_str(arg)),
        );
        Ok(Some("hit-s3".to_owned()))
    })?;
    let serial_hit = ctx.serial::<DemoSerialEvent>(&"s1".to_owned())?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"serial_result","arg":"s1","result":{}}}"#,
            json_opt_str(serial_hit.as_deref())
        ),
    );
    disp_s1.dispose()?;
    disp_s2.dispose()?;
    disp_s3.dispose()?;

    // waterfall
    let log_w1 = Arc::clone(&lines);
    let disp_w1 = ctx.events().on_waterfall::<DemoWaterfallEvent>(move |arg, next| {
        push_line(
            &log_w1,
            format!(
                r#"{{"step":"waterfall","phase":"enter","listener":"W1","arg":{}}}"#,
                json_str(arg)
            ),
        );
        let mut out = next()?;
        out.push_str(":W1");
        push_line(
            &log_w1,
            format!(
                r#"{{"step":"waterfall","phase":"exit","listener":"W1","arg":{}}}"#,
                json_str(arg)
            ),
        );
        Ok(out)
    })?;
    let log_w2 = Arc::clone(&lines);
    let disp_w2 = ctx.events().on_waterfall::<DemoWaterfallEvent>(move |arg, next| {
        push_line(
            &log_w2,
            format!(
                r#"{{"step":"waterfall","phase":"enter","listener":"W2","arg":{}}}"#,
                json_str(arg)
            ),
        );
        let mut out = next()?;
        out.push_str(":W2");
        push_line(
            &log_w2,
            format!(
                r#"{{"step":"waterfall","phase":"exit","listener":"W2","arg":{}}}"#,
                json_str(arg)
            ),
        );
        Ok(out)
    })?;
    let log_inner = Arc::clone(&lines);
    let wf_res = ctx.waterfall::<DemoWaterfallEvent>(&"seed".to_owned(), move || {
        push_line(
            &log_inner,
            r#"{"step":"waterfall","phase":"inner","listener":"inner","arg":"seed"}"#.to_owned(),
        );
        Ok("core".to_owned())
    })?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"waterfall_result","mode":"chain","result":{}}}"#,
            json_str(&wf_res)
        ),
    );
    disp_w1.dispose()?;
    disp_w2.dispose()?;

    // waterfall veto
    let log_v1 = Arc::clone(&lines);
    let disp_v1 = ctx.events().on_waterfall::<DemoWaterfallVetoEvent>(move |arg, _next| {
        push_line(
            &log_v1,
            format!(
                r#"{{"step":"waterfall","phase":"veto","listener":"V1","arg":{}}}"#,
                json_str(arg)
            ),
        );
        Ok("vetoed".to_owned())
    })?;
    let log_v2 = Arc::clone(&lines);
    let disp_v2 = ctx.events().on_waterfall::<DemoWaterfallVetoEvent>(move |arg, next| {
        push_line(
            &log_v2,
            format!(
                r#"{{"step":"waterfall","phase":"enter","listener":"V2","arg":{}}}"#,
                json_str(arg)
            ),
        );
        next()
    })?;
    let log_v_inner = Arc::clone(&lines);
    let wf_veto = ctx.waterfall::<DemoWaterfallVetoEvent>(&"seed2".to_owned(), move || {
        push_line(
            &log_v_inner,
            r#"{"step":"waterfall","phase":"inner","listener":"inner","arg":"seed2"}"#.to_owned(),
        );
        Ok("unreachable".to_owned())
    })?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"waterfall_result","mode":"veto","result":{}}}"#,
            json_str(&wf_veto)
        ),
    );
    disp_v1.dispose()?;
    disp_v2.dispose()?;

    // -------------------------------------------------------------------------
    // 4. Effect / dispose reverse LIFO order & idempotency
    // -------------------------------------------------------------------------
    let log_eff = Arc::clone(&lines);
    let fiber_effects = ctx.plugin(FnPlugin::new("plugin-effects", move |c| {
        push_line(
            &log_eff,
            r#"{"step":"mount","plugin":"plugin-effects"}"#.to_owned(),
        );
        let l1 = Arc::clone(&log_eff);
        let _ = c.effect_fn("eff-1", move || {
            push_line(&l1, r#"{"step":"dispose_effect","label":"eff-1"}"#.to_owned());
            Ok(())
        })?;
        let l2a = Arc::clone(&log_eff);
        let l2b = Arc::clone(&log_eff);
        let _ = c.effect("eff-2", move |scope| {
            scope.defer("eff-2a", move || {
                push_line(&l2a, r#"{"step":"dispose_effect","label":"eff-2a"}"#.to_owned());
                Ok(())
            });
            scope.defer("eff-2b", move || {
                push_line(&l2b, r#"{"step":"dispose_effect","label":"eff-2b"}"#.to_owned());
                Ok(())
            });
            Ok(())
        })?;
        let l3 = Arc::clone(&log_eff);
        let _ = c.effect_fn("eff-3", move || {
            push_line(&l3, r#"{"step":"dispose_effect","label":"eff-3"}"#.to_owned());
            Ok(())
        })?;
        let leak_log = Arc::clone(&log_eff);
        let _ = c.on_emit::<DemoAfterDisposeEvent>(move |tag| {
            push_line(
                &leak_log,
                format!(r#"{{"step":"leaked_listener","tag":{}}}"#, json_str(tag)),
            );
            Ok(())
        })?;
        Ok(())
    }))?;

    fiber_effects.dispose()?;
    // Second dispose must be idempotent.
    fiber_effects.dispose()?;
    ctx.emit::<DemoAfterDisposeEvent>(&"post-dispose".to_owned())?;
    push_line(
        &lines,
        r#"{"step":"after_dispose_emit_done","plugin":"plugin-effects"}"#.to_owned(),
    );

    // -------------------------------------------------------------------------
    // 5. Service disappears after plugin unload/dispose
    // -------------------------------------------------------------------------
    fiber_c.dispose()?;
    fiber_b.dispose()?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_after_unload","unloaded":"plugin-b","service":"beta","present":{}}}"#,
            ctx.has("beta")?
        ),
    );
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_after_unload","unloaded":"plugin-b","service":"alpha","present":{}}}"#,
            ctx.has("alpha")?
        ),
    );

    fiber_a.dispose()?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"service_after_unload","unloaded":"plugin-a","service":"alpha","present":{}}}"#,
            ctx.has("alpha")?
        ),
    );

    // -------------------------------------------------------------------------
    // 6. Missing dependency rejection
    // -------------------------------------------------------------------------
    let missing_applied = Arc::new(AtomicBool::new(false));
    let missing_applied_c = Arc::clone(&missing_applied);
    let missing_res = ctx.plugin(
        FnPlugin::new("plugin-missing", move |_| {
            missing_applied_c.store(true, Ordering::SeqCst);
            Ok(())
        })
        .with_inject(Inject::required(["missing_svc"])),
    );
    let missing_active = match missing_res {
        Ok(fiber) => {
            let is_active = fiber.state() == harness_cordis::FiberState::Active;
            fiber.dispose()?;
            is_active
        }
        Err(_) => false,
    };
    push_line(
        &lines,
        format!(
            r#"{{"step":"missing_dep_mount","plugin":"plugin-missing","applied":{},"active":{}}}"#,
            missing_applied.load(Ordering::SeqCst),
            missing_active
        ),
    );

    let access_rejected = Arc::new(AtomicBool::new(false));
    let access_rejected_c = Arc::clone(&access_rejected);
    let access_probe = ctx.plugin(FnPlugin::new("plugin-access-probe", move |c| {
        if c.locate::<String>("missing_svc").is_err() {
            access_rejected_c.store(true, Ordering::SeqCst);
        }
        Ok(())
    }))?;
    push_line(
        &lines,
        format!(
            r#"{{"step":"missing_dep_access","service":"missing_svc","rejected":{}}}"#,
            access_rejected.load(Ordering::SeqCst)
        ),
    );
    access_probe.dispose()?;

    let final_lines = lines.lock().expect("contract_diff log poisoned").clone();
    Ok(final_lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pure-Rust regression snapshot of the canonical Cordis contract-diff output
    /// (runs under `cargo test` with zero Node/network/filesystem dependencies).
    #[test]
    fn cordis_contract_scenario_matches_canonical_snapshot_and_is_deterministic() {
        let run1 = run_cordis_contract_scenario().unwrap();
        let run2 = run_cordis_contract_scenario().unwrap();
        assert_eq!(run1, run2, "contract scenario output must be deterministic");

        let expected: Vec<&str> = vec![
            r#"{"step":"mount","plugin":"plugin-a"}"#,
            r#"{"step":"provide","plugin":"plugin-a","service":"alpha","value":"v-alpha"}"#,
            r#"{"step":"mount","plugin":"plugin-b"}"#,
            r#"{"step":"inject_read","plugin":"plugin-b","service":"alpha","value":"v-alpha"}"#,
            r#"{"step":"provide","plugin":"plugin-b","service":"beta","value":"v-beta"}"#,
            r#"{"step":"mount","plugin":"plugin-c"}"#,
            r#"{"step":"inject_read","plugin":"plugin-c","service":"alpha","value":"v-alpha"}"#,
            r#"{"step":"inject_read","plugin":"plugin-c","service":"beta","value":"v-beta"}"#,
            r#"{"step":"service_visibility","scope":"root","service":"std:cfg","present":true,"value":"root-cfg"}"#,
            r#"{"step":"service_visibility","scope":"isolated-alpha","service":"alpha","present":false,"value":null}"#,
            r#"{"step":"service_visibility","scope":"isolated-alpha","service":"beta","present":true,"value":"v-beta"}"#,
            r#"{"step":"service_visibility","scope":"isolated-alpha-shadowed","service":"alpha","present":true,"value":"iso-alpha"}"#,
            r#"{"step":"service_visibility","scope":"root-after-iso-shadow","service":"alpha","present":true,"value":"v-alpha"}"#,
            r#"{"step":"service_visibility","scope":"isolated-alpha-after-dispose","service":"alpha","present":false,"value":null}"#,
            r#"{"step":"emit","listener":"L2","payload":"p1"}"#,
            r#"{"step":"emit","listener":"L1","payload":"p1"}"#,
            r#"{"step":"emit","listener":"L3-once","payload":"p1"}"#,
            r#"{"step":"emit","listener":"L2","payload":"p2"}"#,
            r#"{"step":"emit","listener":"L1","payload":"p2"}"#,
            r#"{"step":"bail_visit","listener":"B1","arg":"q1"}"#,
            r#"{"step":"bail_visit","listener":"B2","arg":"q1"}"#,
            r#"{"step":"bail_result","arg":"q1","result":"hit-b2"}"#,
            r#"{"step":"bail_result","arg":"q2","result":null}"#,
            r#"{"step":"serial_visit","listener":"S1","arg":"s1"}"#,
            r#"{"step":"serial_visit","listener":"S2","arg":"s1"}"#,
            r#"{"step":"serial_result","arg":"s1","result":"hit-s2"}"#,
            r#"{"step":"waterfall","phase":"enter","listener":"W1","arg":"seed"}"#,
            r#"{"step":"waterfall","phase":"enter","listener":"W2","arg":"seed"}"#,
            r#"{"step":"waterfall","phase":"inner","listener":"inner","arg":"seed"}"#,
            r#"{"step":"waterfall","phase":"exit","listener":"W2","arg":"seed"}"#,
            r#"{"step":"waterfall","phase":"exit","listener":"W1","arg":"seed"}"#,
            r#"{"step":"waterfall_result","mode":"chain","result":"core:W2:W1"}"#,
            r#"{"step":"waterfall","phase":"veto","listener":"V1","arg":"seed2"}"#,
            r#"{"step":"waterfall_result","mode":"veto","result":"vetoed"}"#,
            r#"{"step":"mount","plugin":"plugin-effects"}"#,
            r#"{"step":"dispose_effect","label":"eff-3"}"#,
            r#"{"step":"dispose_effect","label":"eff-2b"}"#,
            r#"{"step":"dispose_effect","label":"eff-2a"}"#,
            r#"{"step":"dispose_effect","label":"eff-1"}"#,
            r#"{"step":"after_dispose_emit_done","plugin":"plugin-effects"}"#,
            r#"{"step":"service_after_unload","unloaded":"plugin-b","service":"beta","present":false}"#,
            r#"{"step":"service_after_unload","unloaded":"plugin-b","service":"alpha","present":true}"#,
            r#"{"step":"service_after_unload","unloaded":"plugin-a","service":"alpha","present":false}"#,
            r#"{"step":"missing_dep_mount","plugin":"plugin-missing","applied":false,"active":false}"#,
            r#"{"step":"missing_dep_access","service":"missing_svc","rejected":true}"#,
        ];

        assert_eq!(run1, expected);
    }
}
