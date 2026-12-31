import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../server/runtime"
import { createOutcome } from "../../server/teardown/outcome"

export const Route = createFileRoute("/v1/create-outcome")({
  server: { handlers: { POST: route(createOutcome) } },
})
