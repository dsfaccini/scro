import { createFileRoute } from "@tanstack/react-router"
import { getPolicy } from "../../../server/policy/handlers"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/policy/")({
  server: { handlers: { GET: route(getPolicy) } },
})
