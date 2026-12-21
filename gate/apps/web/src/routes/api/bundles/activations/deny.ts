import { createFileRoute } from "@tanstack/react-router"
import { denyBundleActivation } from "../../../../server/bundles/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/bundles/activations/deny")({
  server: { handlers: { POST: route(denyBundleActivation) } },
})
