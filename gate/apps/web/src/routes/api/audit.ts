import { createFileRoute } from "@tanstack/react-router"
import { listAudit } from "../../server/activity"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/audit")({
  server: { handlers: { GET: route(listAudit) } },
})
