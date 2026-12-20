import { createFileRoute } from "@tanstack/react-router"
import { getApproval } from "../../server/approvals/handlers"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/approval")({
  server: { handlers: { GET: route(getApproval) } },
})
