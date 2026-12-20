import { readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { promisify } from "node:util"
import { brotliCompress, constants } from "node:zlib"
import { tanstackStart } from "@tanstack/react-start/plugin/vite"
import viteReact from "@vitejs/plugin-react"
import { defineConfig, type Plugin } from "vite"

const brotli = promisify(brotliCompress)

/**
 * Writes `<file>.br` beside each client script and stylesheet, at brotli's best
 * quality; src/server.ts sends it to a browser that takes br. srvx compresses
 * on the fly at quality 4, which comes out 16% larger.
 */
const precompress = (): Plugin => ({
  name: "scro:precompress",
  apply: "build",
  applyToEnvironment: (environment) => environment.name === "client",
  async writeBundle({ dir = "" }, bundle) {
    for (const name of Object.keys(bundle).filter((f) => /\.(js|css)$/.test(f))) {
      const file = join(dir, name)
      await writeFile(`${file}.br`, await brotli(await readFile(file), { params: { [constants.BROTLI_PARAM_QUALITY]: 11 } }))
    }
  },
})

export default defineConfig({
  server: { port: 3000 },
  // The server bundle carries TanStack Query, so the image installs none of its peers (C238).
  ssr: { noExternal: ["@tanstack/react-query", "@tanstack/query-core"] },
  plugins: [tanstackStart(), viteReact(), precompress()],
})
