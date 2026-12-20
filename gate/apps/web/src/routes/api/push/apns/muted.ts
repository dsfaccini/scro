import { createFileRoute } from "@tanstack/react-router"
import { pushApnsMute } from "../../../../server/notify/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/muted")({
  server: { handlers: { POST: route(pushApnsMute) } },
})
