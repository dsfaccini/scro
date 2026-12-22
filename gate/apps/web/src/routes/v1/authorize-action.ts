import { createFileRoute } from "@tanstack/react-router"
import { authorizeAction } from "../../server/authorize/authorize-action"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/v1/authorize-action")({
  server: { handlers: { POST: route(authorizeAction) } },
})
