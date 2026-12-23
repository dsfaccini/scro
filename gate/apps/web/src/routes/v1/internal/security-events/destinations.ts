import { createFileRoute } from "@tanstack/react-router"
import { securityEventsDestinations } from "../../../../server/notify/security-events"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/v1/internal/security-events/destinations")({
  server: { handlers: { GET: route(securityEventsDestinations) } },
})
