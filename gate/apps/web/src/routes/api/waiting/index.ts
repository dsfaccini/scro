import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { getWaiting } from "../../../server/waiting-handlers"

export const Route = createFileRoute("/api/waiting/")({
  server: { handlers: { GET: route(getWaiting) } },
})
