import { readFileSync } from "node:fs"
import { defineProject } from "vitest/config"
import { localMacVitestDefaults } from "../../vitest.workers.mjs"

// bun build embeds a Markdown file imported `with { type: "text" }` as its
// text; Vite does not, so this loads it the same way for the tests.
export default defineProject({
  test: { ...localMacVitestDefaults() },
  plugins: [
    {
      name: "markdown-text",
      enforce: "pre",
      load: (id) => (id.endsWith(".md") ? `export default ${JSON.stringify(readFileSync(id, "utf8"))}` : undefined),
    },
  ],
})
