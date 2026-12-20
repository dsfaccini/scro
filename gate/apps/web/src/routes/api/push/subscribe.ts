import { createFileRoute } from "@tanstack/react-router"
import { pushSubscribe } from "../../../server/notify/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/push/subscribe")({
  server: { handlers: { POST: route(pushSubscribe) } },
})
