import { createFileRoute } from "@tanstack/react-router"
import { getAuditExportUi } from "../../../server/audit-exports/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/audit-exports/$id")({
  server: { handlers: { GET: ({ request, params }) => route(getAuditExportUi(params.id))({ request }) } },
})
