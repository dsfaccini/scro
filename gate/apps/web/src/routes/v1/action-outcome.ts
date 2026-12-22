import { createFileRoute } from "@tanstack/react-router"
import { actionOutcome } from "../../server/authorize/authorize-action"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/v1/action-outcome")({
  server: { handlers: { POST: route(actionOutcome) } },
})
