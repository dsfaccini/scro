import { createFileRoute } from "@tanstack/react-router"
import { listRememberedPicksRoute } from "../../../server/approvals/remembered-picks"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/remembered-picks/")({
  server: { handlers: { GET: route(listRememberedPicksRoute) } },
})
