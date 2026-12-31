import { createRouter } from "@tanstack/react-router"
import { getGlobalStartContext } from "@tanstack/react-start"
import type { TextSize } from "./lib/text-size-cookie"
import { routeTree } from "./routeTree.gen"

export function getRouter() {
  // On the server, src/server.ts puts the response's CSP nonce in the request
  // context, and the router stamps it on every script and style it renders.
  // The context also carries the text size the request's cookie names.
  const nonce = getGlobalStartContext()?.nonce
  return createRouter({ routeTree, scrollRestoration: true, ...(nonce === undefined ? {} : { ssr: { nonce } }) })
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof getRouter>
    server: { requestContext: { nonce: string; textSize: TextSize } }
  }
}
