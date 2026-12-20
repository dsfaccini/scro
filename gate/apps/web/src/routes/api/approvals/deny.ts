import { createFileRoute } from "@tanstack/react-router"
import { denyApprovalRoute } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/deny")({
  server: { handlers: { POST: route(denyApprovalRoute) } },
})
