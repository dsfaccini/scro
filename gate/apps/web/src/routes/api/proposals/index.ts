import { createFileRoute } from "@tanstack/react-router"
import { listProposals } from "../../../server/policy/proposals"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/proposals/")({
  server: { handlers: { GET: route(listProposals) } },
})
