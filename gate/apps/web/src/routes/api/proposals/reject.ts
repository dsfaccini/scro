import { createFileRoute } from "@tanstack/react-router"
import { rejectProposal } from "../../../server/policy/proposals"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/proposals/reject")({
  server: { handlers: { POST: route(rejectProposal) } },
})
