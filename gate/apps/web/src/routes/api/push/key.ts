import { createFileRoute } from "@tanstack/react-router"
import { pushKey } from "../../../server/notify/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/push/key")({
  server: { handlers: { GET: route(pushKey) } },
})
