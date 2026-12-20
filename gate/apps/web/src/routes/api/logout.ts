import { createFileRoute } from "@tanstack/react-router"
import { logout } from "../../server/session-routes"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/logout")({
  server: { handlers: { POST: route(logout) } },
})
