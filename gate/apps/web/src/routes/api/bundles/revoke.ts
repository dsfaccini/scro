import { createFileRoute } from "@tanstack/react-router"
import { revokeActiveBundle } from "../../../server/bundles/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/bundles/revoke")({
  server: { handlers: { POST: route(revokeActiveBundle) } },
})
