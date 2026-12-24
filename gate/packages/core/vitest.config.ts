import { defineProject } from "vitest/config"
import { localMacVitestDefaults } from "../../vitest.workers.mjs"

// The classifier and the policy evaluator are pure, so the test files of a
// worker share one module graph instead of importing it once per file.
export default defineProject({ test: { isolate: false, ...localMacVitestDefaults() } })
