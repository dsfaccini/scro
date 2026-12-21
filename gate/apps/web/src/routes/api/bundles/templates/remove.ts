import { createFileRoute } from "@tanstack/react-router"
import { removeSavedTemplate } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/templates/remove")({
  server: { handlers: { POST: route(removeSavedTemplate) } },
})
