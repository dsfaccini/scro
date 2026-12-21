import { createFileRoute } from "@tanstack/react-router"
import { denyAuditExportUi } from "../../../server/audit-exports/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/audit-exports/deny")({
  server: { handlers: { POST: route(denyAuditExportUi) } },
})
