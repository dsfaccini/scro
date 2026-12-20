import { createFileRoute } from "@tanstack/react-router"
import { pushApnsUnregister } from "../../../../server/notify/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/push/apns/unregister")({
  server: { handlers: { POST: route(pushApnsUnregister) } },
})
