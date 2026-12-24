import { defineConfig } from "vitest/config"
import { localMacVitestDefaults } from "../vitest.workers.mjs"

export default defineConfig({
  root: import.meta.dirname,
  test: {
    ...localMacVitestDefaults(),
    name: "rehearse-unit",
    include: ["src/rehearse/**/*.unit.test.ts"],
  },
})
