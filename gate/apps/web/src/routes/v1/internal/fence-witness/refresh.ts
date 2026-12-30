import { createFileRoute } from "@tanstack/react-router"
import { refreshFenceWitness } from "../../../../server/fence-witness"
import { route } from "../../../../server/runtime"

export const Route = createFileRoute("/v1/internal/fence-witness/refresh")({
  server: { handlers: { POST: route(refreshFenceWitness) } },
})
