import { createFileRoute } from "@tanstack/react-router"
import { hetznerCreateOutcome } from "../../../server/hetzner/outcome"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/v1/hetzner/create-outcome")({
  server: { handlers: { POST: route(hetznerCreateOutcome) } },
})
