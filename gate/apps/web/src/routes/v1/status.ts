import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../server/runtime"
import { gateStatus } from "../../server/status"

export const Route = createFileRoute("/v1/status")({
  server: { handlers: { GET: route(gateStatus) } },
})
