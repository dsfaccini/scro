import { createFileRoute } from "@tanstack/react-router"
import { pushMute } from "../../../server/notify/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/push/muted")({
  server: { handlers: { POST: route(pushMute) } },
})
