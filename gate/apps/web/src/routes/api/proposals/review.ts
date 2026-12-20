import { createFileRoute } from "@tanstack/react-router"
import { reviewProposalEdits } from "../../../server/policy/proposals"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/proposals/review")({
  server: { handlers: { POST: route(reviewProposalEdits) } },
})
