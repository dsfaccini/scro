import { createFileRoute } from "@tanstack/react-router"
import { listPushDevices } from "../../../../server/notify/handlers"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/api/push/devices/")({
  server: { handlers: { GET: route(listPushDevices) } },
})
