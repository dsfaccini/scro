import { createFileRoute } from "@tanstack/react-router"
import { rebaseProposal } from "../../../server/policy/proposals"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/proposals/rebase")({
  server: { handlers: { POST: route(rebaseProposal) } },
})
