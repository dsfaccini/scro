import { createFileRoute } from "@tanstack/react-router"
import { endApprovalRoute } from "../../../server/approvals/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/approvals/end")({
  server: { handlers: { POST: route(endApprovalRoute) } },
})
