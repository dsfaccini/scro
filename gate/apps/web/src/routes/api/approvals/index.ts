import { createFileRoute } from "@tanstack/react-router"
import { listApprovals } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/")({
  server: { handlers: { GET: route(listApprovals) } },
})
