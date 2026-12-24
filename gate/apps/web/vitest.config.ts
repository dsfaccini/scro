import { defineProject } from "vitest/config"
import { localMacVitestDefaults } from "../../vitest.workers.mjs"

// Its presence keeps vitest from loading vite.config.ts and the TanStack Start plugin.
// The test files of a worker share one module graph instead of importing it
// once per file, which took half of the run. A test that relies on a shared
// fake's defaults, such as testAws in test/aws-gate.ts, resets it first.
export default defineProject({ test: { isolate: false, ...localMacVitestDefaults() } })
