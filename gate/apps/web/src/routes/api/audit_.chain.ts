import { createFileRoute } from "@tanstack/react-router"
import { getAuditChain } from "../../server/activity"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/audit_/chain")({
  server: { handlers: { GET: route(getAuditChain) } },
})
