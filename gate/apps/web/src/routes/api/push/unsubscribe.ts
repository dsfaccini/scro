import { createFileRoute } from "@tanstack/react-router"
import { pushUnsubscribe } from "../../../server/notify/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/push/unsubscribe")({
  server: { handlers: { POST: route(pushUnsubscribe) } },
})
