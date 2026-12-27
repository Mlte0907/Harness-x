// Canonical Cordis contract-diff scenario executed directly against upstream
// DSH `0.4.0rc1` (`upstream/dsh/vendor/cordis/src/*.ts`) via Node v24
// `--experimental-transform-types` + `./register.mjs`.
//
// Provenance:
// - DSH baseline (`dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`):
//   - `upstream/dsh/vendor/cordis/src/context.ts` (Context, isolate)
//   - `upstream/dsh/vendor/cordis/src/reflect.ts` (provide, get, locate, namespace/dot normalization)
//   - `upstream/dsh/vendor/cordis/src/registry.ts` (plugin, inject)
//   - `upstream/dsh/vendor/cordis/src/fiber.ts` (FiberState, effect, LIFO dispose)
//   - `upstream/dsh/vendor/cordis/src/events.ts` (emit, serial, bail, waterfall, prepend, once)
// - Mirror Rust implementation: `crates/harness-cli/src/contract_diff.rs`
// - Known documented differences (recorded in `docs/tasks/M1.5-batch3.yaml` M1.5-005):
//   1. `parallel` dispatch is omitted from this cross-runtime scenario because
//      HarnessX M0/M1 pure-std sync `harness-cordis` intentionally omits `DispatchMode::Parallel`.
//   2. DSH `plugin()`/`dispose()`/`serial()` are async Promises; HarnessX is synchronous.
//   3. Missing `inject` dependency mechanism: DSH leaves the fiber in `FiberState.PENDING`
//      (`applied=false, active=false`), whereas HarnessX synchronously returns `Err(NotFound)`
//      (`applied=false, active=false`). Both sides emit the shared contract (`applied`, `active`)
//      plus direct uninjected/missing-service access rejection (`missing_dep_access`).

import { Context, FiberState } from '@deepseek-ai/cordis'

function record(obj: Record<string, unknown>) {
  process.stdout.write(JSON.stringify(obj) + '\n')
}

async function main() {
  const ctx = new Context() as any

  // ---------------------------------------------------------------------------
  // 1. Plugin mount order & service provide/inject visibility
  // ---------------------------------------------------------------------------
  const fiberA = await ctx.plugin({
    name: 'plugin-a',
    apply(c: any) {
      record({ step: 'mount', plugin: 'plugin-a' })
      c.provide('alpha', 'v-alpha')
      record({ step: 'provide', plugin: 'plugin-a', service: 'alpha', value: 'v-alpha' })
    },
  })

  const fiberB = await ctx.plugin({
    name: 'plugin-b',
    inject: ['alpha'],
    apply(c: any) {
      record({ step: 'mount', plugin: 'plugin-b' })
      const alphaVal = c.get('alpha')
      record({ step: 'inject_read', plugin: 'plugin-b', service: 'alpha', value: alphaVal })
      c.provide('beta', 'v-beta')
      record({ step: 'provide', plugin: 'plugin-b', service: 'beta', value: 'v-beta' })
    },
  })

  const fiberC = await ctx.plugin({
    name: 'plugin-c',
    inject: ['alpha', 'beta'],
    apply(c: any) {
      record({ step: 'mount', plugin: 'plugin-c' })
      record({ step: 'inject_read', plugin: 'plugin-c', service: 'alpha', value: c.get('alpha') })
      record({ step: 'inject_read', plugin: 'plugin-c', service: 'beta', value: c.get('beta') })
    },
  })

  // ---------------------------------------------------------------------------
  // 2. Service dot->colon normalization & isolation visibility
  // ---------------------------------------------------------------------------
  const dispCfg = ctx.provide('std.cfg', 'root-cfg')
  record({
    step: 'service_visibility',
    scope: 'root',
    service: 'std:cfg',
    present: ctx.get('std:cfg') !== undefined,
    value: ctx.get('std:cfg') ?? null,
  })

  const isoCtx = ctx.isolate('alpha')
  record({
    step: 'service_visibility',
    scope: 'isolated-alpha',
    service: 'alpha',
    present: isoCtx.get('alpha') !== undefined,
    value: isoCtx.get('alpha') ?? null,
  })
  record({
    step: 'service_visibility',
    scope: 'isolated-alpha',
    service: 'beta',
    present: isoCtx.get('beta') !== undefined,
    value: isoCtx.get('beta') ?? null,
  })

  const dispIsoAlpha = isoCtx.provide('alpha', 'iso-alpha')
  record({
    step: 'service_visibility',
    scope: 'isolated-alpha-shadowed',
    service: 'alpha',
    present: isoCtx.get('alpha') !== undefined,
    value: isoCtx.get('alpha') ?? null,
  })
  record({
    step: 'service_visibility',
    scope: 'root-after-iso-shadow',
    service: 'alpha',
    present: ctx.get('alpha') !== undefined,
    value: ctx.get('alpha') ?? null,
  })

  await dispIsoAlpha()
  record({
    step: 'service_visibility',
    scope: 'isolated-alpha-after-dispose',
    service: 'alpha',
    present: isoCtx.get('alpha') !== undefined,
    value: isoCtx.get('alpha') ?? null,
  })
  await dispCfg()

  // ---------------------------------------------------------------------------
  // 3. Event bus semantics: emit (prepend + once), bail, serial, waterfall (+veto)
  // ---------------------------------------------------------------------------
  const dispE1 = ctx.on('demo/emit', (payload: string) => {
    record({ step: 'emit', listener: 'L1', payload })
  })
  const dispE2 = ctx.on('demo/emit', (payload: string) => {
    record({ step: 'emit', listener: 'L2', payload })
  }, { prepend: true })
  ctx.once('demo/emit', (payload: string) => {
    record({ step: 'emit', listener: 'L3-once', payload })
  })

  ctx.emit('demo/emit', 'p1')
  ctx.emit('demo/emit', 'p2')
  dispE1()
  dispE2()

  // bail: stops at first non-null/non-false/non-undefined value
  const dispB1 = ctx.on('demo/bail', (arg: string) => {
    record({ step: 'bail_visit', listener: 'B1', arg })
    return undefined
  })
  const dispB2 = ctx.on('demo/bail', (arg: string) => {
    record({ step: 'bail_visit', listener: 'B2', arg })
    return 'hit-b2'
  })
  const dispB3 = ctx.on('demo/bail', (arg: string) => {
    record({ step: 'bail_visit', listener: 'B3', arg })
    return 'hit-b3'
  })
  const bailHit = ctx.bail('demo/bail', 'q1')
  record({ step: 'bail_result', arg: 'q1', result: bailHit ?? null })
  dispB1()
  dispB2()
  dispB3()

  const bailMiss = ctx.bail('demo/bail', 'q2')
  record({ step: 'bail_result', arg: 'q2', result: bailMiss ?? null })

  // serial: sequential dispatch stopping at first bail value
  const dispS1 = ctx.on('demo/serial', (arg: string) => {
    record({ step: 'serial_visit', listener: 'S1', arg })
    return undefined
  })
  const dispS2 = ctx.on('demo/serial', (arg: string) => {
    record({ step: 'serial_visit', listener: 'S2', arg })
    return 'hit-s2'
  })
  const dispS3 = ctx.on('demo/serial', (arg: string) => {
    record({ step: 'serial_visit', listener: 'S3', arg })
    return 'hit-s3'
  })
  const serialHit = await ctx.serial('demo/serial', 's1')
  record({ step: 'serial_result', arg: 's1', result: serialHit ?? null })
  dispS1()
  dispS2()
  dispS3()

  // waterfall: outermost-first wrapping around inner `next`
  const dispW1 = ctx.on('demo/waterfall', (arg: string, next: () => string) => {
    record({ step: 'waterfall', phase: 'enter', listener: 'W1', arg })
    const out = next() + ':W1'
    record({ step: 'waterfall', phase: 'exit', listener: 'W1', arg })
    return out
  })
  const dispW2 = ctx.on('demo/waterfall', (arg: string, next: () => string) => {
    record({ step: 'waterfall', phase: 'enter', listener: 'W2', arg })
    const out = next() + ':W2'
    record({ step: 'waterfall', phase: 'exit', listener: 'W2', arg })
    return out
  })
  const wfRes = ctx.waterfall('demo/waterfall', 'seed', () => {
    record({ step: 'waterfall', phase: 'inner', listener: 'inner', arg: 'seed' })
    return 'core'
  })
  record({ step: 'waterfall_result', mode: 'chain', result: wfRes })
  dispW1()
  dispW2()

  // waterfall veto: listener omits next()
  const dispV1 = ctx.on('demo/waterfall-veto', (arg: string, _next: () => string) => {
    record({ step: 'waterfall', phase: 'veto', listener: 'V1', arg })
    return 'vetoed'
  })
  const dispV2 = ctx.on('demo/waterfall-veto', (arg: string, next: () => string) => {
    record({ step: 'waterfall', phase: 'enter', listener: 'V2', arg })
    return next()
  })
  const wfVeto = ctx.waterfall('demo/waterfall-veto', 'seed2', () => {
    record({ step: 'waterfall', phase: 'inner', listener: 'inner', arg: 'seed2' })
    return 'unreachable'
  })
  record({ step: 'waterfall_result', mode: 'veto', result: wfVeto })
  dispV1()
  dispV2()

  // ---------------------------------------------------------------------------
  // 4. Effect / dispose reverse LIFO order & idempotency
  // ---------------------------------------------------------------------------
  const fiberEffects = await ctx.plugin({
    name: 'plugin-effects',
    apply(c: any) {
      record({ step: 'mount', plugin: 'plugin-effects' })
      c.effect(() => () => {
        record({ step: 'dispose_effect', label: 'eff-1' })
      }, 'eff-1')
      c.effect(function* () {
        yield () => {
          record({ step: 'dispose_effect', label: 'eff-2a' })
        }
        yield () => {
          record({ step: 'dispose_effect', label: 'eff-2b' })
        }
      }, 'eff-2')
      c.effect(() => () => {
        record({ step: 'dispose_effect', label: 'eff-3' })
      }, 'eff-3')
      c.on('demo/after-dispose', (tag: string) => {
        record({ step: 'leaked_listener', tag })
      })
    },
  })

  await fiberEffects.dispose()
  // Second dispose must be a no-op (idempotent).
  await fiberEffects.dispose()
  // Listener owned by disposed fiber must no longer fire.
  ctx.emit('demo/after-dispose', 'post-dispose')
  record({ step: 'after_dispose_emit_done', plugin: 'plugin-effects' })

  // ---------------------------------------------------------------------------
  // 5. Service disappears after plugin unload/dispose
  // ---------------------------------------------------------------------------
  await fiberC.dispose()
  await fiberB.dispose()
  record({
    step: 'service_after_unload',
    unloaded: 'plugin-b',
    service: 'beta',
    present: ctx.get('beta') !== undefined,
  })
  record({
    step: 'service_after_unload',
    unloaded: 'plugin-b',
    service: 'alpha',
    present: ctx.get('alpha') !== undefined,
  })

  await fiberA.dispose()
  record({
    step: 'service_after_unload',
    unloaded: 'plugin-a',
    service: 'alpha',
    present: ctx.get('alpha') !== undefined,
  })

  // ---------------------------------------------------------------------------
  // 6. Missing dependency rejection
  // ---------------------------------------------------------------------------
  let missingApplied = false
  const missingFiber = ctx.plugin({
    name: 'plugin-missing',
    inject: ['missing_svc'],
    apply() {
      missingApplied = true
    },
  })
  await missingFiber
  const missingActive = missingFiber.state === FiberState.ACTIVE
  record({
    step: 'missing_dep_mount',
    plugin: 'plugin-missing',
    applied: missingApplied,
    active: missingActive,
  })
  await missingFiber.dispose()

  let accessRejected = false
  const accessProbe = await ctx.plugin({
    name: 'plugin-access-probe',
    apply(c: any) {
      try {
        void c.missing_svc
      } catch {
        accessRejected = true
      }
    },
  })
  record({
    step: 'missing_dep_access',
    service: 'missing_svc',
    rejected: accessRejected,
  })
  await accessProbe.dispose()
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
