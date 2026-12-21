import { defineConfig } from "vitest/config"

export default defineConfig({
  test: {
    globalSetup: ["./test-tmpdir.ts"],
    projects: ["packages/*", "apps/*", "scripts/canary", "e2e/vitest.unit.config.ts"],
  },
})
