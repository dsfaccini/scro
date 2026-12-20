import { createFileRoute } from "@tanstack/react-router"
import { stopPushDevice } from "../../../../server/notify/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/push/devices/stop")({
  server: { handlers: { POST: route(stopPushDevice) } },
})
