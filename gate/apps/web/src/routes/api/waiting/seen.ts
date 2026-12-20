import { createFileRoute } from "@tanstack/react-router"
import { route } from "../../../server/runtime"
import { seeWaiting } from "../../../server/waiting-handlers"

export const Route = createFileRoute("/api/waiting/seen")({
  server: { handlers: { POST: route(seeWaiting) } },
})
