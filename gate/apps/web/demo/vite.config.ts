/**
 * The docs site demo's build of the gate app (`site/demo/`): the real routes,
 * client-only in TanStack Start's SPA mode under `/docs/demo/app/`, with the
 * demo's client entry, which installs the shim before the app starts.
 * Production builds with `../vite.config.ts` and never imports `demo/`.
 *
 * The header shows the release the demo is built from, `SCRO_DEMO_VERSION`
 * (site/scripts/build-demo.ts), which this build writes where `git archive`
 * writes a deployment's (src/lib/version.ts). A build from a checkout would
 * show `dev`.
 */
import { fileURLToPath } from "node:url"
import { tanstackStart } from "@tanstack/react-start/plugin/vite"
import viteReact from "@vitejs/plugin-react"
import { defineConfig, type Plugin } from "vite"

export const demoBase = "/docs/demo/app"

const version = process.env.SCRO_DEMO_VERSION ?? ""
if (!/^v\d+\.\d+\.\d+$/.test(version)) throw new Error(`SCRO_DEMO_VERSION must name a release, such as v0.6.0; it is "${version}"`)

/** Writes the release into src/lib/version.ts as `git archive` fills in a deployment's. */
const stampVersion: Plugin = {
  name: "scro-demo-version",
  enforce: "pre",
  transform(code, id) {
    if (!id.endsWith("/src/lib/version.ts")) return null
    const placeholder = '"$Format:%(describe:tags)$"'
    if (!code.includes(placeholder)) throw new Error("src/lib/version.ts no longer holds the placeholder the demo stamps")
    return code.replace(placeholder, JSON.stringify(version))
  },
}

export default defineConfig({
  root: fileURLToPath(new URL("..", import.meta.url)),
  base: `${demoBase}/`,
  ssr: { noExternal: ["@tanstack/react-query", "@tanstack/query-core"] },
  environments: {
    client: { build: { outDir: process.env.SCRO_DEMO_APP_OUT ?? "dist-demo/client" } },
    ssr: { build: { outDir: "dist-demo/server" } },
  },
  plugins: [
    stampVersion,
    tanstackStart({
      client: { entry: "../demo/client.tsx" },
      server: { entry: "../demo/server.ts" },
      router: { basepath: demoBase },
      spa: { enabled: true },
    }),
    viteReact(),
  ],
})
