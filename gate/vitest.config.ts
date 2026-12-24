import { defineConfig } from "vitest/config"
import { localMacVitestDefaults } from "./vitest.workers.mjs"

export default defineConfig({
  test: {
    ...localMacVitestDefaults(),
    globalSetup: ["./test-tmpdir.ts"],
    projects: ["packages/*", "apps/*", "scripts/canary", "e2e/vitest.unit.config.ts"],
  },
})
