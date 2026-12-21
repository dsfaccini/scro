import { createFileRoute } from "@tanstack/react-router"
import { listHistoryRequests } from "../../../server/activity"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/history/requests")({
  server: { handlers: { GET: route(listHistoryRequests) } },
})
