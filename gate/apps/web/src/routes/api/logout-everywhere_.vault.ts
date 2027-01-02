import { createFileRoute } from "@tanstack/react-router"
import { logoutEverywhereVaultWide } from "../../server/session-routes"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/logout-everywhere_/vault")({
  server: { handlers: { POST: route(logoutEverywhereVaultWide) } },
})
