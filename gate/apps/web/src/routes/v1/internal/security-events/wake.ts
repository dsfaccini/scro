import { createFileRoute } from "@tanstack/react-router"
import { wakeSecurityEvents } from "../../../../server/notify/security-events"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/v1/internal/security-events/wake")({
  server: { handlers: { POST: route(wakeSecurityEvents) } },
})
