import { createFileRoute } from "@tanstack/react-router"
import { wakeCanaryEvents } from "../../../../server/notify/canary-alerts"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/v1/internal/canary-events/wake")({
  server: { handlers: { POST: route(wakeCanaryEvents) } },
})
