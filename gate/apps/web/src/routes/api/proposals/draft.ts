import { createFileRoute } from "@tanstack/react-router"
import { createProposalDraft } from "../../../server/policy/proposals"
import { route } from "../../../server/runtime"

export const Route = createFileRoute("/api/proposals/draft")({
  server: { handlers: { POST: route(createProposalDraft) } },
})
