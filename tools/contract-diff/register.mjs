// Registers `./hooks.mjs` via Node's `module.register` API for `--import`.
// Usage: node --experimental-transform-types --import ./tools/contract-diff/register.mjs tools/contract-diff/dsh-cordis-scenario.ts

import { register } from 'node:module'

register('./hooks.mjs', import.meta.url)
