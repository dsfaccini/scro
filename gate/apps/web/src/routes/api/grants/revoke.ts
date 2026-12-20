import { createFileRoute } from "@tanstack/react-router"
import { revokeGrant } from "../../../server/activity"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/grants/revoke")({
  server: { handlers: { POST: route(revokeGrant) } },
})
