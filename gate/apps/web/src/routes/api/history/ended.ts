import { createFileRoute } from "@tanstack/react-router"
import { listHistoryEnded } from "../../../server/activity"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/history/ended")({
  server: { handlers: { GET: route(listHistoryEnded) } },
})
