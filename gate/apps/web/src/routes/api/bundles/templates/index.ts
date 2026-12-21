import { createFileRoute } from "@tanstack/react-router"
import { listSavedTemplates } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/templates/")({
  server: { handlers: { GET: route(listSavedTemplates) } },
})
