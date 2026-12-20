import { createFileRoute } from "@tanstack/react-router"
import { sessionStatus } from "../../server/session-routes"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/session")({
  server: { handlers: { GET: route(sessionStatus) } },
})
