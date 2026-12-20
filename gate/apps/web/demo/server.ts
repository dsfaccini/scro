/**
 * The demo build's server entry: SPA mode renders the app's shell with it at
 * build time, and nothing serves it after. Unlike src/server.ts it starts no
 * runtime, database or poller, which would keep the build from exiting. The
 * docs site sends no CSP, so the shell's scripts need no nonce.
 */
import handler, { createServerEntry } from "@tanstack/react-start/server-entry"

export default createServerEntry({ fetch: (request) => handler.fetch(request, { context: { nonce: "", textSize: "default" } }) })
