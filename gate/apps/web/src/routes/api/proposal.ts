import { createFileRoute } from "@tanstack/react-router"
import { getProposal } from "../../server/policy/proposals"
import { route } from "../../server/runtime"

export const Route = createFileRoute("/api/proposal")({
  server: { handlers: { GET: route(getProposal) } },
})
