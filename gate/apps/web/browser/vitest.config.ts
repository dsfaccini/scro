import { defineConfig } from "vitest/config"

// `bun run browser` at the repo root, after the web build. Not part of `bun run check`.
export default defineConfig({
  root: import.meta.dirname,
  test: {
    include: ["**/*.browser.ts"],
    // Lists the moves of the UI flows' tables that no browser check drove.
    globalSetup: ["./flow-coverage.ts"],
    reporters: ["verbose"],
    fileParallelism: false,
    hookTimeout: 120_000,
    testTimeout: 120_000,
  },
})
