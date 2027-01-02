import { readFileSync } from "node:fs"
import { defineConfig } from "vitest/config"
import { releaseSmoke } from "./src/paths.ts"

// `bun run e2e` at the repo root. Not part of `bun run check`: it needs the
// proxy process source (agent_docs/e2e.md).
export default defineConfig({
  root: import.meta.dirname,
  plugins: [
    {
      name: "markdown-text",
      enforce: "pre",
      load: (id) => (id.endsWith(".md") ? `export default ${JSON.stringify(readFileSync(id, "utf8"))}` : undefined),
    },
  ],
  test: {
    include: [releaseSmoke ? "src/first-approval.smoke.ts" : "src/**/*.test.ts"],
    exclude: ["src/**/*.unit.test.ts"],
    // Builds both processes and prepares the CLI once per run (src/build.ts).
    globalSetup: ["src/build.ts"],
    reporters: ["verbose"],
    fileParallelism: false,
    hookTimeout: 600_000,
    testTimeout: 180_000,
  },
})
