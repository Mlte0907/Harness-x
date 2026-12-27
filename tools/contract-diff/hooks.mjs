// Node.js ESM customization hooks for running upstream DSH vendor/cordis
// directly from TypeScript source without `pnpm install` or modifying `upstream/`.
//
// Provenance:
// - DSH baseline: `dsh-v0.4.0-rc.1` @ `a27af8b2726eccfcbdbffc1c79b5100248bb81bc`
//   - `@deepseek-ai/cordis`   -> `upstream/dsh/vendor/cordis/src/index.ts`
//   - `@deepseek-ai/cosmokit` -> `upstream/dsh/vendor/cosmokit/src/index.ts`
//   - `@standard-schema/spec` -> empty virtual module (type-only import in fiber.ts/registry.ts)
// - Task card: `docs/tasks/M1.5-batch3.yaml` (M1.5-005)

import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const REPO_ROOT = path.resolve(__dirname, '..', '..')

const CORDIS_ENTRY = pathToFileURL(
  path.join(REPO_ROOT, 'upstream', 'dsh', 'vendor', 'cordis', 'src', 'index.ts'),
).href

const COSMOKIT_ENTRY = pathToFileURL(
  path.join(REPO_ROOT, 'upstream', 'dsh', 'vendor', 'cosmokit', 'src', 'index.ts'),
).href

const STANDARD_SCHEMA_URL = 'virtual:@standard-schema/spec'

export async function resolve(specifier, context, nextResolve) {
  if (specifier === '@deepseek-ai/cordis') {
    return { url: CORDIS_ENTRY, shortCircuit: true }
  }
  if (specifier === '@deepseek-ai/cosmokit') {
    return { url: COSMOKIT_ENTRY, shortCircuit: true }
  }
  if (specifier === '@standard-schema/spec') {
    return { url: STANDARD_SCHEMA_URL, shortCircuit: true }
  }
  return nextResolve(specifier, context)
}

export async function load(url, context, nextLoad) {
  if (url === STANDARD_SCHEMA_URL) {
    return {
      format: 'module',
      shortCircuit: true,
      source: 'export {};\n',
    }
  }
  return nextLoad(url, context)
}
