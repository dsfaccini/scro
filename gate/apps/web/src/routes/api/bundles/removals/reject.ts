import { createFileRoute } from "@tanstack/react-router"
import { rejectBundleRemoval } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/removals/reject")({
  server: { handlers: { POST: route(rejectBundleRemoval) } },
})
