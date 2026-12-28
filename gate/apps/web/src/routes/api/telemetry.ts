import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../server/runtime"
import { telemetryRoute } from "../../server/telemetry/handlers"

export const Route = createFileRoute("/api/telemetry")({
  server: { handlers: { POST: route(telemetryRoute) } },
})
