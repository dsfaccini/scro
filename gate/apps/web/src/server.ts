import { fileURLToPath } from "node:url"
import handler, { createServerEntry } from "@tanstack/react-start/server-entry"
import { staticMiddleware } from "srvx/static"
import { textSizeOf } from "./lib/text-size"
import { runtime } from "./server/runtime"
import { createNonce, robotsResponse, withSecurityHeaders } from "./server/security-headers"
import { stopOnSignal } from "./server/shutdown"

// Build the app at startup: open and migrate the database, and print a setup
// code while no passkey exists. A failure here stops the server.
await runtime.context()

// The production build serves its client assets from here, so they get the
// security headers too. In dev, Vite serves them before this handler runs.
const clientDir = fileURLToPath(new URL("../client", import.meta.url))
const serveStatic = staticMiddleware({ dir: clientDir })
// Vite names every file under /assets/ by a hash of its content, so a browser
// may keep one for good and never ask again. Files such as sw.js keep their
// names across builds and get no such header. The build writes a brotli copy
// of each script and stylesheet there (vite.config.ts), sent to a browser that
// takes br.
const serveHashed = staticMiddleware({ dir: clientDir, maxAge: 31_536_000, immutable: true, encodings: { br: ".br" } })

const entry = createServerEntry({
  async fetch(request) {
    const nonce = createNonce()
    const robots = robotsResponse(request)
    if (robots !== null) return withSecurityHeaders(robots, nonce)
    const serve = new URL(request.url).pathname.startsWith("/assets/") ? serveHashed : serveStatic
    const textSize = textSizeOf(request.headers.get("cookie"))
    const response = await serve(request, () => handler.fetch(request, { context: { nonce, textSize } }))
    return withSecurityHeaders(response, nonce)
  },
})

// srvx reads its server options from the default export. The keep-alive
// timeout stays above the proxy process's idle timeout for its connections
// here (GateIdleTimeout, proxy/internal/gate), so the gate never closes
// a connection the proxy process is about to send a call on.
export default { fetch: entry.fetch, plugins: [stopOnSignal], node: { keepAliveTimeout: 5_000 } }
