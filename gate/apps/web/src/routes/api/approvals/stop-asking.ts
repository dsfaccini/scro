import { createFileRoute } from "@tanstack/react-router"
import { stopAskingRoute } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/stop-asking")({
  server: { handlers: { POST: route(stopAskingRoute) } },
})
