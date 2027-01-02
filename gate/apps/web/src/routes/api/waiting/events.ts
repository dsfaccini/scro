import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { getWaitingEvents } from "../../../server/waiting-handlers"

export const Route = createFileRoute("/api/waiting/events")({
  server: { handlers: { GET: route(getWaitingEvents) } },
})
