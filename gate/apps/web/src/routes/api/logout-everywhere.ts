import { createFileRoute } from "@tanstack/react-router"
import { logoutEverywhere } from "../../server/session-routes"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/logout-everywhere")({
  server: { handlers: { POST: route(logoutEverywhere) } },
})
