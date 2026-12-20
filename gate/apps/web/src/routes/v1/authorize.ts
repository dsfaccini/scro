import { createFileRoute } from "@tanstack/react-router"
import { authorize } from "../../server/authorize/authorize"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/v1/authorize")({
  server: { handlers: { POST: route(authorize) } },
})
