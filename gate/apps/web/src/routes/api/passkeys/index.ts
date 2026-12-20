import { createFileRoute } from "@tanstack/react-router"
import { listPasskeys } from "../../../server/session-routes"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/passkeys/")({
  server: { handlers: { GET: route(listPasskeys) } },
})
