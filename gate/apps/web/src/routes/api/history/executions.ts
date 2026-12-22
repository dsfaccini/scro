import { createFileRoute } from "@tanstack/react-router"
import { listActionExecutions } from "../../../server/activity"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/history/executions")({
  server: { handlers: { GET: route(listActionExecutions) } },
})
