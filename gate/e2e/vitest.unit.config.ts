import { defineConfig } from "vitest/config"

export default defineConfig({
  root: import.meta.dirname,
  test: {
    name: "rehearse-unit",
    include: ["src/rehearse/**/*.unit.test.ts"],
  },
})
